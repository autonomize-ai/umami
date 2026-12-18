{{/* Expand the name of the chart. */}}
{{- define "umami.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/* Fully qualified app name. */}}
{{- define "umami.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name (include "umami.name" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "umami.postgresql.fullname" -}}
{{- printf "%s-postgresql" (include "umami.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "umami.labels" -}}
app.kubernetes.io/name: {{ include "umami.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: genesis
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
{{- end -}}

{{- define "umami.selectorLabels" -}}
app.kubernetes.io/name: {{ include "umami.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{/*
Registry for PLATFORM-built images, mirroring genesis-lib.image so
`--set global.imageRegistry=<customer-acr>` relocates umami along with every
other platform image (the customer-registry-first install path). The `default`
also covers an explicitly empty value, not just a missing key.
*/}}
{{- define "umami.imageRegistry" -}}
{{- dig "imageRegistry" "" (.Values.global | default dict) | default "sprintregistry.azurecr.io" -}}
{{- end -}}

{{/*
Image reference. A digest, when set, wins over the tag so the pulled image is
immutable — required for the bundled Postgres, whose only public Chainguard tag
is the floating `latest`.

`registry` is OPTIONAL and prefixes the repository. Pass it for platform images,
whose repository is a bare name (`genesis-umami`) that global.imageRegistry
relocates. Omit it for third-party images that carry their own registry in
`repository` (cgr.dev/chainguard/postgres), which must not be rewritten — the
bundled Postgres is pulled from Chainguard directly, not from the platform ACR.

Usage: include "umami.image" (dict "img" .Values.image "registry" (include "umami.imageRegistry" .))
       include "umami.image" (dict "img" .Values.postgresql.image)
*/}}
{{- define "umami.image" -}}
{{- $repo := .img.repository -}}
{{- with .registry }}{{ $repo = printf "%s/%s" . $repo }}{{ end -}}
{{- if .img.digest -}}
{{- printf "%s@%s" $repo .img.digest -}}
{{- else -}}
{{- printf "%s:%s" $repo .img.tag -}}
{{- end -}}
{{- end -}}

{{/*
secretKeyRef body (name + key) for DATABASE_URL, shared by every container that
reads Umami's own connection. existingSecretKey names the key inside the user's
database.existingSecret only: the chart's own Secret always writes DATABASE_URL
(templates/secret.yaml), so a key override without an existingSecret must not
be applied to it -- an umbrella can then preset the key for overlays that point
at a shared Secret without breaking installs that let the chart own the URL.
*/}}
{{- define "umami.databaseUrlSecretKeyRef" -}}
{{- if .Values.database.existingSecret -}}
name: {{ .Values.database.existingSecret }}
key: {{ .Values.database.existingSecretKey | quote }}
{{- else -}}
name: {{ include "umami.fullname" . }}
key: "DATABASE_URL"
{{- end -}}
{{- end -}}

{{/*
Reuse a key already present in this chart's Secret (so helm upgrade doesn't
rotate generated credentials) or fall back to a freshly generated value.
Usage: include "umami.persistedOrRandom" (dict "ctx" . "key" "APP_SECRET" "len" 40)
*/}}
{{- define "umami.persistedOrRandom" -}}
{{- $ctx := .ctx -}}
{{- $existing := lookup "v1" "Secret" $ctx.Release.Namespace (include "umami.fullname" $ctx) -}}
{{- if and $existing $existing.data (hasKey $existing.data .key) -}}
{{- index $existing.data .key | b64dec -}}
{{- else -}}
{{- randAlphaNum (int .len) -}}
{{- end -}}
{{- end -}}

{{/*
Resolve a credential ONCE per render and memoise it on .Values, so every call
site in every template observes the same value.

Without this, each call to a generating helper mints a fresh random string on a
first install (no Secret exists yet to look up). That is how DATABASE_URL and
POSTGRES_PASSWORD came to disagree: Postgres initialised with one password while
Umami connected with another. Memoising makes the invariant structural rather
than something each call site has to remember to preserve.
Usage: include "umami.resolveOnce" (dict "ctx" . "into" $someDict "field" "_pw" "key" "POSTGRES_PASSWORD" "explicit" $v "len" 24)
*/}}
{{- define "umami.resolveOnce" -}}
{{- $into := .into -}}
{{- if not (hasKey $into .field) -}}
{{- $_ := set $into .field (.explicit | default (include "umami.persistedOrRandom" (dict "ctx" .ctx "key" .key "len" .len))) -}}
{{- end -}}
{{- get $into .field -}}
{{- end -}}

{{/* APP_SECRET: explicit value wins, else persisted, else generated (once). */}}
{{- define "umami.appSecret" -}}
{{- include "umami.resolveOnce" (dict "ctx" . "into" .Values.app "field" "_resolvedAppSecret" "key" "APP_SECRET" "explicit" .Values.app.appSecret "len" 40) -}}
{{- end -}}

{{/* Bundled-Postgres password: explicit value wins, else persisted, else generated (once). */}}
{{- define "umami.postgresPassword" -}}
{{- include "umami.resolveOnce" (dict "ctx" . "into" .Values.postgresql.auth "field" "_resolvedPassword" "key" "POSTGRES_PASSWORD" "explicit" .Values.postgresql.auth.password "len" 24) -}}
{{- end -}}

{{/*
Effective database auth method: this chart's value, else the platform's
global.database.authMethod, else "password". Inheriting from global is what lets
an environment already running on managed identity pick it up with no extra
configuration here.
*/}}
{{- define "umami.databaseAuthMethod" -}}
{{- $global := .Values.global | default dict -}}
{{- $gdb := dig "database" dict $global -}}
{{- .Values.database.authMethod | default (dig "authMethod" "" $gdb) | default "password" -}}
{{- end -}}

{{/*
True when Entra/Workload-Identity auth is in effect.

BOTH spellings are accepted, because the rest of the platform accepts both:
docs/GLOBAL-VALUES-REFERENCE.md documents the underscore, the umbrella prereq
guard allows it ("mirror that here rather than rejecting an overlay the platform
actually honours"), and genesis-de-db-auth-secret.yaml matches on either. Hyphen
only would treat `managed_identity` as password auth and then fail the WHOLE
umbrella render on a missing external.url — an optional default-off bundle
blocking a platform upgrade, with an error naming the wrong key.
*/}}
{{- define "umami.usesManagedIdentity" -}}
{{- if has (include "umami.databaseAuthMethod" .) (list "managed-identity" "managed_identity") -}}true{{- end -}}
{{- end -}}

{{/*
Name of the ServiceAccount the pod runs as. Workload Identity binds a federated
credential to a specific ServiceAccount + namespace, so this must be stable.

With neither create nor name set, inherit the platform's shared SA
(global.serviceAccount.name, i.e. genesis-platform-sa) exactly as every
genesis-lib service does. The umbrella already creates it WITH the
azure.workload.identity annotations AND the registry pull secrets, so MI works
with no per-environment Entra change and no extra pull-secret wiring. Without
this fallback the pod silently runs as `default` — a blank SA no federated
credential is bound to — so the render looks complete and the first database
connection fails.

Deliberately NOT genesis-lib's hardcoded "genesis-platform-sa" default: a
standalone install has no global, and naming an SA that does not exist stops the
pod from starting. Empty keeps the pre-existing behaviour there.
*/}}
{{- define "umami.serviceAccountName" -}}
{{- if .Values.serviceAccount.name -}}
{{- .Values.serviceAccount.name -}}
{{- else if .Values.serviceAccount.create -}}
{{- include "umami.fullname" . -}}
{{- else -}}
{{- dig "name" "" (dig "serviceAccount" dict (.Values.global | default dict)) -}}
{{- end -}}
{{- end -}}

{{/*
Image pull secrets in the platform's OWN shape:
global.serviceAccount.imagePullSecrets.{enabled,secretNames} — what
genesis-lib.imagePullSecrets reads and what every env-values overlay sets
(values-integration.yaml enables `acr-auth` there). The Bitnami-style
`global.imagePullSecrets` is set in NO values file in this repo, so reading that
address yields a blank and umami would be the one service that ignores a
platform-wide registry credential — ImagePullBackOff as soon as
image.repository is repointed at the ACR mirror, as values.yaml advises.

A chart-local imagePullSecrets (standard [{name: …}] form) overrides global for
standalone use. Redundant once the pod inherits genesis-platform-sa, which
already carries these — kept for a dedicated-SA or standalone install.
*/}}
{{- define "umami.imagePullSecrets" -}}
{{- if .Values.imagePullSecrets -}}
{{- toYaml .Values.imagePullSecrets -}}
{{- else -}}
{{- $gips := dig "imagePullSecrets" dict (dig "serviceAccount" dict (.Values.global | default dict)) -}}
{{- if $gips.enabled -}}
{{- range $gips.secretNames | default list }}
- name: {{ . }}
{{- end }}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
Workload-identity annotations, mirroring genesis-lib.serviceAccountAnnotations so
this subchart behaves like every other platform service. That includes
global.serviceAccount.annotations: an org that stamps every ServiceAccount
platform-wide (cost centre, ownership, compliance) must not find umami's the one
exception. Precedence mirrors genesis-lib's merge order — workload identity, then
global, then chart-local — where the first writer of a key wins.

Only reached when serviceAccount.create=true. On the default path the pod
inherits genesis-platform-sa, which the umbrella already annotates.
*/}}
{{- define "umami.serviceAccountAnnotations" -}}
{{- $annotations := dict -}}
{{- $mi := dig "managedIdentity" dict (.Values.global | default dict) -}}
{{- if $mi.enabled -}}
{{- if eq (default "azure" $mi.provider) "azure" -}}
{{- $_ := set $annotations "azure.workload.identity/client-id" (dig "azure" "clientId" "" $mi | toString) -}}
{{- $_ := set $annotations "azure.workload.identity/tenant-id" (dig "azure" "tenantId" "" $mi | toString) -}}
{{- else if eq $mi.provider "aws" -}}
{{- $_ := set $annotations "eks.amazonaws.com/role-arn" (dig "aws" "roleArn" "" $mi | toString) -}}
{{- end -}}
{{- end -}}
{{- $annotations = merge $annotations (dig "annotations" dict (dig "serviceAccount" dict (.Values.global | default dict))) -}}
{{- $annotations = merge $annotations (.Values.serviceAccount.annotations | default dict) -}}
{{- if $annotations -}}
{{- toYaml $annotations -}}
{{- end -}}
{{- end -}}

{{/*
Structured host/port/user/sslMode, each falling back to the platform's
global.database.* so a customer overlay does not restate what it already
configured for every other service.
*/}}
{{- define "umami.dbHost" -}}
{{- $gdb := dig "database" dict (.Values.global | default dict) -}}
{{- .Values.database.external.host | default (dig "host" "" $gdb) | required "database.external.host (or global.database.host) is required when database.bundled=false" -}}
{{- end -}}

{{- define "umami.dbPort" -}}
{{- $gdb := dig "database" dict (.Values.global | default dict) -}}
{{- $p := .Values.database.external.port | default (dig "port" 0 $gdb) -}}
{{- if $p }}{{ $p }}{{ else }}5432{{ end -}}
{{- end -}}

{{- define "umami.dbUser" -}}
{{- $gdb := dig "database" dict (.Values.global | default dict) -}}
{{- .Values.database.external.user | default (dig "username" "" $gdb) | required "database.external.user (or global.database.username) is required when database.bundled=false" -}}
{{- end -}}

{{- define "umami.dbSslMode" -}}
{{- $gdb := dig "database" dict (.Values.global | default dict) -}}
{{- .Values.database.external.sslMode | default (dig "sslMode" "" $gdb) | default "require" -}}
{{- end -}}

{{/*
Query string shared by every non-bundled URL: schema isolation and TLS mode.
*/}}
{{- define "umami.dbQuery" -}}
{{- $q := list -}}
{{- with .Values.database.external.schema }}{{ $q = append $q (printf "schema=%s" .) }}{{ end -}}
{{- $q = append $q (printf "sslmode=%s" (include "umami.dbSslMode" .)) -}}
{{- printf "?%s" (join "&" $q) -}}
{{- end -}}

{{/*
DATABASE_URL for the bundled or external Postgres (used in the chart Secret).

The bundled password MUST be passed in rather than resolved here: on a first
install there is no Secret to look up, so every call to umami.postgresPassword
mints a *different* random string. Resolving it once in secret.yaml and threading
it through keeps DATABASE_URL and POSTGRES_PASSWORD in agreement — otherwise
Postgres initialises with one password while Umami connects with another.
Usage: include "umami.databaseUrl" (dict "ctx" . "password" $pw)
*/}}
{{- define "umami.databaseUrl" -}}
{{- $ctx := .ctx -}}
{{- if $ctx.Values.database.bundled -}}
{{- printf "postgresql://%s:%s@%s:5432/%s" $ctx.Values.postgresql.auth.username .password (include "umami.postgresql.fullname" $ctx) $ctx.Values.postgresql.auth.database -}}
{{- else if include "umami.usesManagedIdentity" $ctx -}}
{{- /*
  Managed identity: deliberately NO password in the URL. The credential is a
  short-lived Entra token the application fetches per connection, so anything
  embedded here would be stale within the hour. `user` must be the Entra
  principal mapped on the server (pgaadauth_create_principal).
*/ -}}
{{- printf "postgresql://%s@%s:%s/%s%s"
      (include "umami.dbUser" $ctx)
      (include "umami.dbHost" $ctx)
      (include "umami.dbPort" $ctx)
      $ctx.Values.database.external.name
      (include "umami.dbQuery" $ctx) -}}
{{- else -}}
{{- /*
  Password auth against an external server. The credential must arrive as a
  whole connection string (or via database.existingSecret) — this chart
  deliberately offers no structured password field, so a plaintext password
  never has to live in values.yaml.
*/ -}}
{{- required "database.external.url is required when database.bundled=false with password auth and no existingSecret is set" $ctx.Values.database.external.url -}}
{{- end -}}
{{- end -}}

{{/*
Secret holding the credentials the staff-access containers need
(UMAMI_ADMIN_PASSWORD, UMAMI_STAFF_PASSWORD).

Defaults to the platform secret when one is configured for the app, so these
sit beside APP_SECRET and rotate in the same place, rather than introducing a
third Secret for two keys.
*/}}
{{- define "umami.staffSecretName" -}}
{{- if .Values.staffSetup.existingSecret -}}
{{- .Values.staffSetup.existingSecret -}}
{{- else if .Values.app.existingSecret -}}
{{- .Values.app.existingSecret -}}
{{- else -}}
{{- include "umami.fullname" . -}}
{{- end -}}
{{- end -}}

{{/*
Umami user id for the shared staff account.

CALCULATED, not stored -- the same reasoning as the website ids each app's
chart derives. `uuidv4` would return a new value on every render, so every
ArgoCD sync would create another account and orphan the last one; a `lookup`
of what already exists is always empty under `helm template`, which is exactly
how ArgoCD renders. A pure function of the release name survives both.

Sliced into the 8-4-4-4-12 shape with the version ('4') and variant ('a')
characters forced, because Umami validates the id strictly and rejects
anything that merely looks uuid-shaped.

Override staffSetup.userId to pin an exact value.
*/}}
{{- define "umami.staffUserId" -}}
{{- if .Values.staffSetup.userId -}}
{{- .Values.staffSetup.userId -}}
{{- else -}}
{{- $h := sha256sum (printf "%s/umami-staff" (include "umami.fullname" .)) -}}
{{- printf "%s-%s-4%s-a%s-%s" (substr 0 8 $h) (substr 8 12 $h) (substr 13 16 $h) (substr 17 20 $h) (substr 20 32 $h) -}}
{{- end -}}
{{- end -}}

{{/*
  umami.platformHost — the host every tenant-isolation site id is seeded with.

  The environment's public host, the same value genesis-lib.singleDomainHost
  gives (global.routing.host, else "ai-studio.<global.domain | default
  local.dev>"). This chart does not depend on genesis-lib -- it also renders
  standalone -- so it cannot call that helper. Only the bridge computes site
  ids, but the value must stay the same for the life of an environment: a
  different host string is a different hash, so every org's existing site
  would stop being addressable, silently.

  `dig` rather than direct paths, because .Values.global is nil standalone.
  bridge.reconcile.platformHost overrides it for the rare case both sides are
  known to agree on something else.
*/}}
{{- define "umami.platformHost" -}}
{{- $global := .Values.global | default dict -}}
{{- $override := dig "reconcile" "platformHost" "" (.Values.bridge | default dict) -}}
{{- if $override -}}
{{- $override -}}
{{- else if dig "routing" "host" "" $global -}}
{{- dig "routing" "host" "" $global -}}
{{- else -}}
{{- printf "ai-studio.%s" (dig "domain" "" $global | default "local.dev") -}}
{{- end -}}
{{- end -}}

{{/*
  umami.bridgeRequiredRoles — the roles the bridge admits at its entry path, as
  a comma-separated string. `requiredRoles` when non-empty, else the original
  single `requiredRole`.
*/}}
{{- define "umami.bridgeRequiredRoles" -}}
{{- if .Values.bridge.requiredRoles -}}
{{- join "," .Values.bridge.requiredRoles -}}
{{- else -}}
{{- .Values.bridge.requiredRole -}}
{{- end -}}
{{- end -}}

{{/*
  umami.dashboardSwitch — resolve one of the switches that follow the staff
  dashboard (keycloak.setup.enabled, redis.enabled, bridge.reconcile.enabled).
  An explicit true or false (a bool, or the strings "true"/"false") wins. Unset
  -- the shipped "" or an absent key -- follows global.umamiDashboard.enabled,
  which is off when the umbrella does not set it. Any other value refuses the
  render, so a typo cannot read as "off". Renders "true" or "false".
  Call with (dict "ctx" . "key" "<values path>" "value" <the value>).
*/}}
{{- define "umami.dashboardSwitch" -}}
{{- $v := .value -}}
{{- if or (kindIs "bool" $v) (and (kindIs "string" $v) (or (eq $v "true") (eq $v "false"))) -}}
{{- toString $v -}}
{{- else if and (not (kindIs "invalid" $v)) (ne (toString $v) "") -}}
{{- fail (printf "genesis-umami: %s must be true, false or \"\" (follow global.umamiDashboard.enabled); got %q" .key (toString $v)) -}}
{{- else -}}
{{- toString (eq (toString (dig "umamiDashboard" "enabled" false (.ctx.Values.global | default dict))) "true") -}}
{{- end -}}
{{- end -}}

{{/* umami.dashboardEnabled — the umbrella's staff-dashboard flag as "true"/"false". */}}
{{- define "umami.dashboardEnabled" -}}
{{- toString (eq (toString (dig "umamiDashboard" "enabled" false (.Values.global | default dict))) "true") -}}
{{- end -}}

{{/*
  umami.redisCaSecretName — the Secret holding the Redis server's CA (key ca.crt).
  redis.caCert.secretName when set, else global.redis.caCert.secretName: the
  umbrella names the in-cluster Redis CA there for every genesis-lib chart, and
  this chart has no genesis-lib, so it reads the same key itself. Empty when
  neither is set. `dig` rather than direct paths: .Values.global is nil
  standalone, and redis.caCert may be absent.
*/}}
{{- define "umami.redisCaSecretName" -}}
{{- $own := dig "caCert" "secretName" "" (.Values.redis | default dict) -}}
{{- if $own -}}
{{- $own -}}
{{- else -}}
{{- dig "redis" "caCert" "secretName" "" (.Values.global | default dict) -}}
{{- end -}}
{{- end -}}

{{/* The three resolved switches, each "true" or "false". */}}
{{- define "umami.redisEnabled" -}}
{{- include "umami.dashboardSwitch" (dict "ctx" . "key" "redis.enabled" "value" .Values.redis.enabled) -}}
{{- end -}}
{{- define "umami.keycloakSetupEnabled" -}}
{{- include "umami.dashboardSwitch" (dict "ctx" . "key" "keycloak.setup.enabled" "value" .Values.keycloak.setup.enabled) -}}
{{- end -}}
{{- define "umami.reconcileEnabled" -}}
{{- include "umami.dashboardSwitch" (dict "ctx" . "key" "bridge.reconcile.enabled" "value" (dig "reconcile" "enabled" "" .Values.bridge)) -}}
{{- end -}}

{{/*
  umami.dashboardGuards — fail-closed checks for a dashboard that would be
  switched on by the flag but could not work. Only the FOLLOWED (unset) switches
  are checked here, so an overlay that sets a switch explicitly keeps today's
  behaviour; the chart's own checks (tenantSignIn role gate, reconciler inputs)
  still apply to both. Renders nothing.
*/}}
{{- define "umami.dashboardGuards" -}}
{{- if and .Values.enabled (eq (include "umami.dashboardEnabled" .) "true") -}}
{{- if not .Values.bridge.enabled -}}
{{- fail "genesis-umami: global.umamiDashboard.enabled is true but bridge.enabled is false -- the gateway's dashboard route targets the login bridge; enable the bridge or switch the dashboard off" -}}
{{- end -}}
{{- /* Unlike the other two switches, an explicit redis.enabled: false cannot
     be a working opt-out while the dashboard is on: the bridge mints every
     dashboard session (staff and tenant) through Umami's /api/auth/sso, which
     answers 500 "Redis is disabled" without REDIS_URL. A REDIS_URL supplied
     through app.extraEnv is the one supported way to run Redis outside this
     chart's composition, so it satisfies the check. */ -}}
{{- if ne (include "umami.redisEnabled" .) "true" -}}
{{- $extRedis := false -}}
{{- range (.Values.app.extraEnv | default list) -}}
{{- if eq (toString (dig "name" "" .)) "REDIS_URL" -}}{{- $extRedis = true -}}{{- end -}}
{{- end -}}
{{- if not $extRedis -}}
{{- fail "genesis-umami: global.umamiDashboard.enabled is true but redis.enabled is false and app.extraEnv supplies no REDIS_URL -- the login bridge mints every dashboard session through Umami's /api/auth/sso, which fails without Redis; enable redis, supply REDIS_URL through app.extraEnv, or switch the dashboard off" -}}
{{- end -}}
{{- end -}}
{{- $kcSet := .Values.keycloak.setup.enabled -}}
{{- if and (not (kindIs "bool" $kcSet)) (eq (toString $kcSet) "") (or (not .Values.keycloak.setup.redirectUri) (not .Values.keycloak.setup.webOrigin)) -}}
{{- fail "genesis-umami: keycloak.setup follows global.umamiDashboard.enabled but keycloak.setup.redirectUri / webOrigin are empty -- set both (the route's redirect_uri and the platform origin), or set keycloak.setup.enabled explicitly" -}}
{{- end -}}
{{- $redisSet := .Values.redis.enabled -}}
{{- if and (not (kindIs "bool" $redisSet)) (eq (toString $redisSet) "") .Values.redis.tls (not (include "umami.redisCaSecretName" .)) -}}
{{- fail "genesis-umami: redis follows global.umamiDashboard.enabled with tls on but redis.caCert.secretName is empty and global.redis.caCert.secretName is unset -- name the CA Secret for the in-cluster Redis in either, or set redis.enabled explicitly" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
Pod tolerations for every pod this chart renders (umami + bridge Deployment,
staff-setup Job, bundled PostgreSQL StatefulSet). Same contract as
genesis-lib.tolerations for a cpu-class chart, without depending on genesis-lib:
  1. A non-empty chart `tolerations` list wins outright.
  2. Otherwise global.scheduling.tolerations (the environment's CPU list).
  3. scheduling.inheritGlobalTolerations: false keeps this chart off that list.
All Umami pods are CPU workloads, so global.scheduling.gpu.tolerations is never
read. Renders nothing when no list applies.
*/}}
{{- define "genesis-umami.tolerations" -}}
{{- $tolerations := .Values.tolerations -}}
{{- if not $tolerations -}}
{{- $scheduling := .Values.scheduling | default dict -}}
{{- if or (not (hasKey $scheduling "inheritGlobalTolerations")) $scheduling.inheritGlobalTolerations -}}
{{- $tolerations = ((.Values.global | default dict).scheduling | default dict).tolerations -}}
{{- end -}}
{{- end -}}
{{- with $tolerations }}{{ toYaml . }}{{ end -}}
{{- end -}}

{{/* Internal TLS without a genesis-lib dependency: the same global.internalTls keys, Secret (tls.crt, tls.key, ca.crt)
     and mount path as genesis-lib's internalTls helpers. Off unless global.internalTls.enabled; off renders as before. */}}
{{- define "umami.internalTls.enabled" -}}
{{- if eq (toString (dig "internalTls" "enabled" false (.Values.global | default dict))) "true" -}}true{{- end -}}
{{- end -}}

{{/* Opts the Deployment in to the provisioner's roll when the leaf rotates: the same label and rule as
     genesis-lib.internalTls.workloadLabels, only with the switch on, on the workload's own metadata. */}}
{{- define "umami.internalTls.workloadLabels" -}}
{{- if include "umami.internalTls.enabled" . }}
genesis.autonomize.ai/internal-tls-reload: "true"
{{- end }}
{{- end -}}

{{- define "umami.internalTls.secretName" -}}
{{- dig "internalTls" "secretName" "" (.Values.global | default dict) | default "genesis-internal-tls" -}}
{{- end -}}

{{/* Where the Secret is mounted: global.internalTls.mountPath, the same key and default as genesis-lib. */}}
{{- define "umami.internalTls.mountPath" -}}
{{- trimSuffix "/" (dig "internalTls" "mountPath" "" (.Values.global | default dict) | default "/etc/genesis/internal-tls") -}}
{{- end -}}

{{- define "umami.internalTls.caPath" -}}{{ include "umami.internalTls.mountPath" . }}/ca.crt{{- end -}}

{{/* GENESIS_TLS_* env entries (list items, no indentation). */}}
{{- define "umami.internalTls.env" -}}
{{- $dir := include "umami.internalTls.mountPath" . }}
- name: GENESIS_TLS_CERT
  value: {{ printf "%s/tls.crt" $dir | quote }}
- name: GENESIS_TLS_KEY
  value: {{ printf "%s/tls.key" $dir | quote }}
- name: GENESIS_TLS_CA
  value: {{ printf "%s/ca.crt" $dir | quote }}
{{- end -}}

{{- define "umami.internalTls.volumeMount" -}}
- name: internal-tls
  mountPath: {{ include "umami.internalTls.mountPath" . }}
  readOnly: true
{{- end -}}

{{/* Client-only pods (the staff-setup Job) verify peers and serve nothing: ca.crt alone, never tls.key, same name. */}}
{{- define "umami.internalTls.caVolume" -}}
- name: internal-tls
  secret:
    secretName: {{ include "umami.internalTls.secretName" . | quote }}
    defaultMode: 0444
    items:
      - key: ca.crt
        path: ca.crt
{{- end -}}

{{/* The pod volume. 0440: the pod's fsGroup (podSecurityContext) makes it readable. */}}
{{- define "umami.internalTls.volume" -}}
- name: internal-tls
  secret:
    secretName: {{ include "umami.internalTls.secretName" . | quote }}
    defaultMode: 0440
{{- end -}}

{{/* NODE_EXTRA_CA_CERTS takes one file and the app already uses it for the Redis CA. With both, the bridge gets a
     merged file (platform CA + Redis CA) written by an init container at pod start; otherwise it points at ca.crt. */}}
{{- define "umami.internalTls.mergeCA" -}}
{{- if and (include "umami.internalTls.enabled" .) (eq (include "umami.redisEnabled" .) "true") .Values.redis.tls (include "umami.redisCaSecretName" .) -}}true{{- end -}}
{{- end -}}

{{- define "umami.internalTls.caFile" -}}
{{- if include "umami.internalTls.mergeCA" . -}}/etc/genesis/ca-bundle/bundle.pem{{- else -}}{{ include "umami.internalTls.caPath" . }}{{- end -}}
{{- end -}}

{{/* True when a URL's host is in-cluster: a bare Service name, *.svc, *.svc.cluster.local, localhost or 127.0.0.1.
     Internal TLS changes only traffic to such hosts; any other host (a customer-hosted Keycloak, say) is left as is. */}}
{{- define "umami.internalTls.isInternalUrl" -}}
{{- $h := regexReplaceAll "^[a-zA-Z][a-zA-Z0-9+.-]*://" (. | toString | lower) "" -}}
{{- $h = regexReplaceAll "[/?#].*$" $h "" -}}
{{- $h = regexReplaceAll "^[^@]*@" $h "" -}}
{{- if not (hasPrefix "[" $h) -}}
{{- $h = regexReplaceAll ":[0-9]+$" $h "" -}}
{{- if or (not (contains "." $h)) (hasSuffix ".svc" $h) (hasSuffix ".svc.cluster.local" $h) (eq $h "localhost") (eq $h "127.0.0.1") -}}true{{- end -}}
{{- end -}}
{{- end -}}

{{/* An in-cluster http:// URL becomes https:// when internal TLS is on, like genesis-lib.internalTls.url (loopback
     excepted), so turning the switch on needs no other values change. Any other URL renders as written. */}}
{{- define "umami.internalTls.url" -}}
{{- $u := .url | default "" | toString -}}
{{- $host := regexReplaceAll ":[0-9]+$" (regexReplaceAll "^[^@]*@" (regexReplaceAll "[/?#].*$" (regexReplaceAll "^[a-zA-Z][a-zA-Z0-9+.-]*://" ($u | lower) "") "") "") "" -}}
{{- $loop := has $host (list "localhost" "127.0.0.1") -}}
{{- if and (include "umami.internalTls.enabled" .ctx) (hasPrefix "http://" ($u | lower)) (include "umami.internalTls.isInternalUrl" $u) (not $loop) -}}
https://{{ substr 7 (len $u) $u }}
{{- else -}}
{{ $u }}
{{- end -}}
{{- end -}}
