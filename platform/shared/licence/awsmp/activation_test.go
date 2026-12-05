// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package awsmp

import (
	"errors"
	"testing"
)

func envOf(m map[string]string) Env { return func(k string) string { return m[k] } }

func base() map[string]string {
	return map[string]string{
		EnvLicenseSource:  SourceAWSMarketplace,
		"DEPLOYMENT_MODE": "in-vpc-enterprise",
		"ORG_ID":          "mp-1b2c3d4e-0000-1111-2222-333344445555",
	}
}

func TestActivate(t *testing.T) {
	type tc struct {
		name       string
		mut        func(map[string]string)
		enterprise bool
		active     bool
		refuse     string // Error.Reason, "" for no error
	}
	cases := []tc{
		{name: "all conditions hold", enterprise: true, active: true},
		{name: "alias invpc resolves to in-vpc-enterprise", mut: func(m map[string]string) { m["DEPLOYMENT_MODE"] = "invpc" }, enterprise: true, active: true},
		{name: "banking vertical", mut: func(m map[string]string) { m["DEPLOYMENT_MODE"] = "in-vpc-banking" }, enterprise: true, active: true},
		{name: "source unset", mut: func(m map[string]string) { delete(m, EnvLicenseSource) }, enterprise: true},
		{name: "source spelled differently", mut: func(m map[string]string) { m[EnvLicenseSource] = "AWS-Marketplace" }, enterprise: true},
		{name: "saas mode ignores the source", mut: func(m map[string]string) { m["DEPLOYMENT_MODE"] = "saas" }, enterprise: true},
		{name: "community-saas ignores the source", mut: func(m map[string]string) { m["DEPLOYMENT_MODE"] = "community-saas" }, enterprise: true},
		{name: "unset mode ignores the source", mut: func(m map[string]string) { delete(m, "DEPLOYMENT_MODE") }, enterprise: true},
		{name: "community posture is the exit, never a refusal", mut: func(m map[string]string) { m["DEPLOYMENT_MODE"] = "community" }, enterprise: true},
		{name: "licence transition is the exit even with in-vpc mode", mut: func(m map[string]string) { m["AXONFLOW_LICENCE_TRANSITION"] = "community" }, enterprise: true},
		{name: "transition with an empty ORG_ID still boots as Community", mut: func(m map[string]string) {
			m["DEPLOYMENT_MODE"] = "community"
			m["AXONFLOW_LICENCE_TRANSITION"] = "community"
			delete(m, "ORG_ID")
		}, enterprise: true},
		{name: "community build refuses", enterprise: false, refuse: "community_build"},
		{name: "unrecognised mode refuses loudly", mut: func(m map[string]string) { m["DEPLOYMENT_MODE"] = "in-vpc-enterprse" }, enterprise: true, refuse: "deployment_mode_unrecognised"},
		{name: "mode with whitespace is unrecognised", mut: func(m map[string]string) { m["DEPLOYMENT_MODE"] = " in-vpc-enterprise" }, enterprise: true, refuse: "deployment_mode_unrecognised"},
		{name: "key and source both set refuse", mut: func(m map[string]string) { m["AXONFLOW_LICENSE_KEY"] = "AXON-x" }, enterprise: true, refuse: "two_licence_sources"},
		{name: "ORG_ID unset refuses", mut: func(m map[string]string) { delete(m, "ORG_ID") }, enterprise: true, refuse: "org_id_unset"},
		{name: "ORG_ID blank refuses", mut: func(m map[string]string) { m["ORG_ID"] = "  " }, enterprise: true, refuse: "org_id_unset"},
		{name: "ORG_ID dev sentinel refuses", mut: func(m map[string]string) { m["ORG_ID"] = DevOrgSentinel }, enterprise: true, refuse: "org_id_dev_sentinel"},
		{name: "ORG_ID with whitespace refuses", mut: func(m map[string]string) { m["ORG_ID"] = "acme " }, enterprise: true, refuse: "org_id_whitespace"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := base()
			if c.mut != nil {
				c.mut(m)
			}
			d, err := Activate(envOf(m), c.enterprise)
			if c.refuse != "" {
				var e *Error
				if !errors.As(err, &e) || e.Reason != c.refuse {
					t.Fatalf("got %+v, %v; want refusal %s", d, err, c.refuse)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected refusal: %v", err)
			}
			if d.Active != c.active {
				t.Fatalf("Active = %v (%s); want %v", d.Active, d.Why, c.active)
			}
			if d.Active && d.OrgID != m["ORG_ID"] {
				t.Fatalf("OrgID = %q; want the raw ORG_ID %q", d.OrgID, m["ORG_ID"])
			}
		})
	}
}
