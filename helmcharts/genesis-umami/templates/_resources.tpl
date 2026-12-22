{{/*
Resources of the umami container, resolved per key (requests.cpu, limits.memory, ...):
  chart defaults < global.resourceProfile < explicit `resources`.

Applies to the umami container only; the bridge, the staff-setup Job, the bundled
PostgreSQL and the CA-merge init container keep their own resources.

The chart defaults live here, not in values.yaml, so an explicit value can be told
apart from a default: values.yaml ships `resources: {}`. An explicit leaf or block
wins over the profile and the defaults; an explicit null removes it, as Helm's null
did against the former inline default.

global.resourceProfile is unset by default, and the resolved resources are then the
chart defaults overlaid with the explicit values, exactly what values.yaml used to
merge to. "dev" is the only profile, an explicit opt-in: genesis-develop's values set
global.resourceProfile: dev for every chart that has one. The selector is a string,
"" for none, and a name this chart does not define fails the render, as in
genesis-idp and genesis-worker. `dig` rather than direct paths: .Values.global is
nil standalone.
*/}}
{{- define "genesis-umami.resourceDefaults" -}}
requests:
  cpu: 100m
  memory: 256Mi
limits:
  cpu: 500m
  memory: 512Mi
{{- end -}}

{{/* Dev: the requests genesis-develop has run with (50m / 320Mi, set from Dev usage);
     the limits stay the chart's. Observed on genesis-develop, 30 days to 2026-12-22:
     CPU p99 about 22m (peak 29m), umami working set peak 312Mi over 7 days and 396Mi
     over 30, no restart, no OOM. */}}
{{- define "genesis-umami.resourceProfiles" -}}
dev:
  requests:
    cpu: 50m
    memory: 320Mi
{{- end -}}

{{/* "" or a profile name from genesis-umami.resourceProfiles. */}}
{{- define "genesis-umami.resourceProfile" -}}
{{- $profile := dig "resourceProfile" nil (.Values.global | default dict) -}}
{{- if not (kindIs "invalid" $profile) -}}
{{- $profiles := include "genesis-umami.resourceProfiles" . | fromYaml -}}
{{- if not (kindIs "string" $profile) -}}
{{- fail (printf "global.resourceProfile must be a string (\"\" or one of %s), got %v" (keys $profiles | sortAlpha | join ", ") $profile) -}}
{{- end -}}
{{- if and $profile (not (hasKey $profiles $profile)) -}}
{{- fail (printf "global.resourceProfile %q is not a profile of this chart; use \"\" or one of %s" $profile (keys $profiles | sortAlpha | join ", ")) -}}
{{- end -}}
{{- $profile -}}
{{- end -}}
{{- end -}}

{{/* The resolved resources of the umami container, as YAML. */}}
{{- define "genesis-umami.resources" -}}
{{- $layers := list (include "genesis-umami.resourceDefaults" . | fromYaml) -}}
{{- $profile := include "genesis-umami.resourceProfile" . -}}
{{- if $profile -}}
{{- $layers = append $layers (index (include "genesis-umami.resourceProfiles" . | fromYaml) $profile | default dict) -}}
{{- end -}}
{{- $layers = append $layers (.Values.resources | default dict) -}}
{{- $out := dict -}}
{{- range $layer := $layers -}}
{{- range $block, $v := $layer -}}
{{- if kindIs "invalid" $v -}}
{{- $_ := unset $out $block -}}
{{- else if kindIs "map" $v -}}
{{- if not (kindIs "map" (get $out $block)) -}}{{- $_ := set $out $block dict -}}{{- end -}}
{{- $dst := get $out $block -}}
{{- range $key, $q := $v -}}
{{- if kindIs "invalid" $q -}}{{- $_ := unset $dst $key -}}{{- else -}}{{- $_ := set $dst $key $q -}}{{- end -}}
{{- end -}}
{{- else -}}
{{- $_ := set $out $block $v -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- toYaml $out -}}
{{- end -}}
