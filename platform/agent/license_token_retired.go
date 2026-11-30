// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

import (
	"log"
	"net/http"
	"strings"
	"sync"

	logutil "axonflow/platform/shared/logger"
)

// licenseTokenHeader is the header the retired Plugin Pro licence token
// travelled in. Plugins set it from AXONFLOW_LICENSE_TOKEN (or a token file),
// and the Codex plugin wrote it into ~/.codex/config.toml at install, so a
// request can still carry one after the product is gone.
const licenseTokenHeader = "X-License-Token"

// licenseTokenNoticeHeader names what happened to the header. Plugin Pro was
// retired with zero sales (#4821); the token earns nothing, so it is ignored,
// not refused: a 401 would turn a stale environment variable into an outage
// on otherwise valid traffic.
const (
	licenseTokenNoticeHeader = "X-Axonflow-Notice"
	licenseTokenNoticeValue  = "license_token_retired"
)

// retiredLicenseTokenLogged remembers the clients already told, so the info
// line is written once per client per process. It is bounded: past the cap
// the set is cleared, which only means a client is logged once more.
var (
	retiredLicenseTokenMu     sync.Mutex
	retiredLicenseTokenLogged = map[string]struct{}{}
)

const retiredLicenseTokenLogCap = 10000

// retiredLicenseTokenNotice strips X-License-Token from every request before
// any handler sees it, answers X-Axonflow-Notice: license_token_retired, and
// logs at info once per client. The request is otherwise decided exactly as it
// would be without the header.
func retiredLicenseTokenNotice(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(licenseTokenHeader) != "" {
			r.Header.Del(licenseTokenHeader)
			w.Header().Set(licenseTokenNoticeHeader, licenseTokenNoticeValue)
			logRetiredLicenseTokenOnce(retiredLicenseTokenClient(r))
		}
		next.ServeHTTP(w, r)
	})
}

// retiredLicenseTokenClient names the caller for the log line without
// authenticating it: the Basic username (a community-saas tenant id), else
// the X-Axonflow-Client header, else "unknown". It never reads a secret.
func retiredLicenseTokenClient(r *http.Request) string {
	if user, _, ok := r.BasicAuth(); ok && strings.TrimSpace(user) != "" {
		return strings.TrimSpace(user)
	}
	if client := strings.TrimSpace(r.Header.Get("X-Axonflow-Client")); client != "" {
		return "client:" + client
	}
	return "unknown"
}

func logRetiredLicenseTokenOnce(client string) {
	retiredLicenseTokenMu.Lock()
	_, seen := retiredLicenseTokenLogged[client]
	if !seen {
		if len(retiredLicenseTokenLogged) >= retiredLicenseTokenLogCap {
			retiredLicenseTokenLogged = map[string]struct{}{}
		}
		retiredLicenseTokenLogged[client] = struct{}{}
	}
	retiredLicenseTokenMu.Unlock()
	if !seen {
		log.Printf("[AUTH] info: X-License-Token ignored for %s: Plugin Pro is retired (#4821); remove AXONFLOW_LICENSE_TOKEN", logutil.Sanitize(client))
	}
}
