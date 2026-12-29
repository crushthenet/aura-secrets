package vault

import (
	"bufio"
	"context"
	"fmt"
	"sort"
	"strings"
)

// ImportPreview summarizes key-only changes for a dotenv import (never includes secret values).
type ImportPreview struct {
	Added     []string `json:"added"`
	Updated   []string `json:"updated"`
	Unchanged []string `json:"unchanged"`
	Applied   bool     `json:"applied"`
}

// ParseDotEnv parses a .env file into a KEY->VALUE map (supporting comments, export prefix, and quotes).
func ParseDotEnv(raw string) map[string]string {
	out := map[string]string{}
	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:eq])
		val := strings.TrimSpace(line[eq+1:])
		if len(val) >= 2 && ((val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'')) {
			quote := val[0]
			val = val[1 : len(val)-1]
			if quote == '"' {
				val = strings.ReplaceAll(val, `\n`, "\n")
				val = strings.ReplaceAll(val, `\"`, `"`)
			}
		}
		if key != "" {
			out[key] = val
		}
	}
	return out
}

// ImportDotEnv previews (when apply=false) or applies (when apply=true) a dotenv import into project/env.
func (v *Vault) ImportDotEnv(ctx context.Context, project, env, rawDotEnv string, apply bool) (ImportPreview, error) {
	if _, err := v.requireDEK(); err != nil {
		return ImportPreview{}, err
	}
	parsed := ParseDotEnv(rawDotEnv)
	existing, err := v.ExportEnvMap(ctx, project, env)
	if err != nil {
		return ImportPreview{}, err
	}

	keys := make([]string, 0, len(parsed))
	for k := range parsed {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	prev := ImportPreview{Applied: apply}
	for _, k := range keys {
		val := parsed[k]
		if cur, ok := existing[k]; !ok {
			prev.Added = append(prev.Added, k)
		} else if cur != val {
			prev.Updated = append(prev.Updated, k)
		} else {
			prev.Unchanged = append(prev.Unchanged, k)
			continue
		}
		if apply {
			if _, err := v.SetSecret(ctx, project, env, "", k, "", []byte(val)); err != nil {
				return prev, err
			}
		}
	}
	if apply {
		_ = v.addAudit(ctx, "operator", "secret.import", project, env, "", "ok",
			fmt.Sprintf("added=%d updated=%d unchanged=%d", len(prev.Added), len(prev.Updated), len(prev.Unchanged)))
	}
	return prev, nil
}
