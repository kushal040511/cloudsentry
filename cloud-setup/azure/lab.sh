#!/usr/bin/env bash
# CloudSentry Azure lab - a small, nearly-free, deliberately misconfigured setup to scan.
#
#   az login                      # sign in first (Azure for Students or Azure free account)
#   bash lab.sh setup             # create the lab
#   bash lab.sh status
#   bash lab.sh teardown          # delete everything the lab created
#
# Optional: LOCATION=eastus bash lab.sh setup   (Azure for Students only allows some regions)
#
# Cost: one empty Standard_LRS storage account (a few cents at most) - everything else
# (resource group, roles, app registration, activity log) is free.
set -uo pipefail

RG="cs-lab-rg"
LOCATION="${LOCATION:-centralindia}"
APP="cs-lab-ci-pipeline"
WILD_ROLE="CS Lab Wildcard Role"
UNUSED_ROLE="CS Lab Unused Role"

ok()   { echo "  [ok]   $*"; }
skip() { echo "  [skip] $*"; }

command -v az >/dev/null || { echo "Azure CLI not found. Install it: brew install azure-cli"; exit 1; }
SUB=$(az account show --query id -o tsv 2>/dev/null) || { echo "Run 'az login' first."; exit 1; }
SUBNAME=$(az account show --query name -o tsv)
SCOPE="/subscriptions/$SUB"

setup() {
  echo; echo "Azure subscription: $SUBNAME ($SUB), region $LOCATION"; echo
  az group create -n "$RG" -l "$LOCATION" -o none && ok "resource group $RG" || { echo "Could not create $RG in $LOCATION. Try LOCATION=eastus"; exit 1; }

  # 1. confidential storage account that allows anonymous blob access + shared keys  -> AZ-STG-003, AZ-STG-005
  SA=$(az storage account list -g "$RG" --query "[?starts_with(name,'cslab')].name | [0]" -o tsv)
  if [ -z "$SA" ]; then
    SA="cslab$(LC_ALL=C tr -dc 'a-z0-9' </dev/urandom | head -c 10)"
    if az storage account create -n "$SA" -g "$RG" -l "$LOCATION" --sku Standard_LRS --kind StorageV2 \
         --allow-blob-public-access true --allow-shared-key-access true --min-tls-version TLS1_2 \
         --tags data-classification=confidential "contains=sample customer records (fake)" -o none; then
      ok "storage account $SA: confidential, anonymous blob access ALLOWED, shared keys on"
    else
      skip "storage account (a subscription policy may forbid public blob access - that is a good thing)"
    fi
  else
    ok "storage account $SA already exists"
  fi

  # 2. CI service principal with Owner on the WHOLE subscription and a 2-year secret  -> AZ-RBAC-001, AZ-ENTRA-009
  APPID=$(az ad app list --display-name "$APP" --query "[0].appId" -o tsv 2>/dev/null)
  if [ -z "$APPID" ]; then
    if az ad sp create-for-rbac --name "$APP" --role Owner --scopes "$SCOPE" --years 2 -o none 2>/dev/null \
       || az ad sp create-for-rbac --name "$APP" --role Owner --scopes "$SCOPE" -o none 2>/dev/null; then
      APPID=$(az ad app list --display-name "$APP" --query "[0].appId" -o tsv)
      ok "service principal $APP: Owner on the subscription, client secret valid 2 years (secret discarded)"
    else
      skip "service principal - your directory does not let you register apps (common in university tenants)"
    fi
  else
    ok "service principal $APP already exists"
  fi

  # 3. custom role with "*" assigned at the lab resource group  -> AZ-RBAC-003
  if [ -z "$(az role definition list --custom-role-only true --name "$WILD_ROLE" --query '[0].id' -o tsv)" ]; then
    az role definition create -o none --role-definition "{\"Name\": \"$WILD_ROLE\", \"IsCustom\": true,
      \"Description\": \"CloudSentry lab: wildcard custom role (Owner in disguise)\", \"Actions\": [\"*\"],
      \"NotActions\": [], \"AssignableScopes\": [\"$SCOPE/resourceGroups/$RG\"]}" && ok "custom role '$WILD_ROLE' (Actions: *)"
  else ok "custom role '$WILD_ROLE' already exists"; fi
  if [ -n "$APPID" ]; then
    for i in 1 2 3 4 5 6; do   # new roles/principals take a moment to replicate
      az role assignment create --assignee "$APPID" --role "$WILD_ROLE" --scope "$SCOPE/resourceGroups/$RG" -o none 2>/dev/null \
        && { ok "'$WILD_ROLE' assigned to $APP on $RG"; break; }
      sleep 10
    done
  fi

  # 4. custom role nobody uses  -> AZ-RBAC-012
  if [ -z "$(az role definition list --custom-role-only true --name "$UNUSED_ROLE" --query '[0].id' -o tsv)" ]; then
    az role definition create -o none --role-definition "{\"Name\": \"$UNUSED_ROLE\", \"IsCustom\": true,
      \"Description\": \"CloudSentry lab: unused custom role\", \"Actions\": [\"Microsoft.Storage/storageAccounts/read\"],
      \"NotActions\": [], \"AssignableScopes\": [\"$SCOPE/resourceGroups/$RG\"]}" && ok "custom role '$UNUSED_ROLE' (no assignments)"
  else ok "custom role '$UNUSED_ROLE' already exists"; fi

  echo
  echo "Done. Expected findings: AZ-RBAC-001, AZ-RBAC-003, AZ-RBAC-012, AZ-ENTRA-009, AZ-STG-003, AZ-STG-005"
  echo "======================================================================"
  echo "Put these lines in cloudsentry/.env:"
  echo
  echo "AZURE_SUBSCRIPTION_ID=$SUB"
  echo "AZURE_SUBSCRIPTION_NAME=$SUBNAME"
  echo "CLOUDSENTRY_AZURE_DEPLOY_RG=$RG"
  echo "======================================================================"
}

status() {
  echo "resource group: $(az group show -n "$RG" --query name -o tsv 2>/dev/null || echo -)"
  echo "storage:        $(az storage account list -g "$RG" --query '[].name' -o tsv 2>/dev/null | tr '\n' ' ')"
  echo "app:            $(az ad app list --display-name "$APP" --query '[0].appId' -o tsv 2>/dev/null)"
  echo "custom roles:   $(az role definition list --custom-role-only true --query "[?starts_with(roleName,'CS Lab')].roleName" -o tsv | tr '\n' ',')"
}

teardown() {
  APPID=$(az ad app list --display-name "$APP" --query "[0].appId" -o tsv 2>/dev/null)
  if [ -n "$APPID" ]; then
    az role assignment delete --assignee "$APPID" --scope "$SCOPE" -o none 2>/dev/null
    az role assignment delete --assignee "$APPID" --scope "$SCOPE/resourceGroups/$RG" -o none 2>/dev/null
    az ad app delete --id "$APPID" && ok "deleted app $APP and its role assignments"
  fi
  for R in "$WILD_ROLE" "$UNUSED_ROLE"; do
    for A in $(az role assignment list --all --role "$R" --query '[].id' -o tsv 2>/dev/null); do az role assignment delete --ids "$A" -o none; done
    az role definition delete --name "$R" --custom-role-only true --scope "$SCOPE/resourceGroups/$RG" -o none 2>/dev/null && ok "deleted role '$R'"
  done
  az group delete -n "$RG" --yes --no-wait 2>/dev/null && ok "deleting resource group $RG (takes a minute in the background)"
}

case "${1:-}" in
  setup) setup ;;
  status) status ;;
  teardown) teardown ;;
  *) echo "usage: bash lab.sh setup|status|teardown"; exit 1 ;;
esac
