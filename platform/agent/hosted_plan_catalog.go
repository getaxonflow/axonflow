// Copyright 2026 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package agent

// The Hosted plan catalogue (#5214): Hosted Starter, Hosted Team and Hosted
// Scale, each with its own Stripe price and its own limits, all read from the
// deployment's configuration by plan name. Nothing here is a hard-coded price
// or limit: the template sets every value, and a plan whose values are not all
// set is not offered (checkout refuses it, the catalogue omits it).
//
// Hosted Starter keeps the variable names it has always had, so a deployment
// that sets only those keeps working exactly as before:
//
//	AXONFLOW_HOSTED_MONTHLY_PRICE_ID        the Stripe price
//	AXONFLOW_HOSTED_STARTER_PRICE_USD_MONTHLY  the list price shown ("9.99" when unset)
//	AXONFLOW_HOSTED_INCLUDED_EVENTS         governed events per UTC month
//	AXONFLOW_HOSTED_INCLUDED_CASES          new cases per UTC month (shown; not counted)
//	AXONFLOW_HOSTED_INCLUDED_SEATS          Portal seats
//	AXONFLOW_HOSTED_RETENTION_DAYS          audit retention
//	COMMUNITY_SAAS_MINUTE_LIMIT_PRO         governed requests per minute
//
// Hosted Team and Hosted Scale use one prefix each,
// AXONFLOW_HOSTED_TEAM_ and AXONFLOW_HOSTED_SCALE_, with the suffixes
// MONTHLY_PRICE_ID, PRICE_USD_MONTHLY, INCLUDED_EVENTS, INCLUDED_CASES,
// INCLUDED_SEATS, RETENTION_DAYS and BURST_PER_MINUTE.

import (
	"errors"
	"log"
	"os"
	"regexp"
	"strconv"
	"strings"
)

const (
	hostedPlanTeam  = "hosted_team"
	hostedPlanScale = "hosted_scale"
)

// hostedSellablePlans are the plans a person can buy, in the order the
// catalogue lists them.
var hostedSellablePlans = []string{hostedPlanStarter, hostedPlanTeam, hostedPlanScale}

// hostedPlanLimits is one plan's configured price and limits.
type hostedPlanLimits struct {
	Name            string
	DisplayName     string
	PriceID         string
	PriceUSDMonthly string
	GovernedEvents  int64
	Cases           int64
	Seats           int64
	RetentionDays   int64
	BurstPerMinute  int64
}

type hostedPlanEnv struct {
	display, priceID, priceUSD, events, cases, seats, retention, burst string
	defaultPriceUSD                                                    string
}

var hostedPlanEnvs = map[string]hostedPlanEnv{
	hostedPlanStarter: {
		display: "Hosted Starter", priceID: "AXONFLOW_HOSTED_MONTHLY_PRICE_ID",
		priceUSD: "AXONFLOW_HOSTED_STARTER_PRICE_USD_MONTHLY", defaultPriceUSD: "9.99",
		events: "AXONFLOW_HOSTED_INCLUDED_EVENTS", cases: "AXONFLOW_HOSTED_INCLUDED_CASES",
		seats: "AXONFLOW_HOSTED_INCLUDED_SEATS", retention: "AXONFLOW_HOSTED_RETENTION_DAYS",
		burst: "COMMUNITY_SAAS_MINUTE_LIMIT_PRO",
	},
	hostedPlanTeam:  hostedPrefixedPlanEnv("Hosted Team", "AXONFLOW_HOSTED_TEAM_"),
	hostedPlanScale: hostedPrefixedPlanEnv("Hosted Scale", "AXONFLOW_HOSTED_SCALE_"),
}

func hostedPrefixedPlanEnv(display, prefix string) hostedPlanEnv {
	return hostedPlanEnv{
		display: display, priceID: prefix + "MONTHLY_PRICE_ID", priceUSD: prefix + "PRICE_USD_MONTHLY",
		events: prefix + "INCLUDED_EVENTS", cases: prefix + "INCLUDED_CASES", seats: prefix + "INCLUDED_SEATS",
		retention: prefix + "RETENTION_DAYS", burst: prefix + "BURST_PER_MINUTE",
	}
}

// hostedPriceUSDPattern is a list price as the catalogue shows it: dollars and
// exactly two cents digits.
var hostedPriceUSDPattern = regexp.MustCompile(`^[0-9]{1,6}\.[0-9]{2}$`)

// hostedPlanDisplayName is a plan's name as people read it.
func hostedPlanDisplayName(plan string) string {
	if env, ok := hostedPlanEnvs[plan]; ok {
		return env.display
	}
	if plan == hostedPlanInternal {
		return "Hosted (internal)"
	}
	return "Hosted"
}

// hostedPlanLimitsFor reads one sellable plan's price and limits. The Stripe
// price id is NOT required here (the limits of a subscription on the plan do
// not depend on whether checkout can sell it today); hostedPlanOffered adds
// that requirement.
func hostedPlanLimitsFor(plan string) (hostedPlanLimits, error) {
	env, ok := hostedPlanEnvs[plan]
	if !ok {
		return hostedPlanLimits{}, errors.New("unknown Hosted plan " + plan)
	}
	readPositive := func(name string) (int64, error) {
		value, err := strconv.ParseInt(strings.TrimSpace(os.Getenv(name)), 10, 64)
		if err != nil || value <= 0 {
			return 0, errors.New(name + " must be a positive integer")
		}
		return value, nil
	}
	limits := hostedPlanLimits{Name: plan, DisplayName: env.display, PriceID: strings.TrimSpace(os.Getenv(env.priceID))}
	limits.PriceUSDMonthly = strings.TrimSpace(os.Getenv(env.priceUSD))
	if limits.PriceUSDMonthly == "" {
		limits.PriceUSDMonthly = env.defaultPriceUSD
	}
	if !hostedPriceUSDPattern.MatchString(limits.PriceUSDMonthly) {
		return hostedPlanLimits{}, errors.New(env.priceUSD + " must be a price such as 99.99")
	}
	var err error
	for _, field := range []struct {
		name string
		dst  *int64
	}{
		{env.events, &limits.GovernedEvents}, {env.cases, &limits.Cases}, {env.seats, &limits.Seats},
		{env.retention, &limits.RetentionDays}, {env.burst, &limits.BurstPerMinute},
	} {
		if *field.dst, err = readPositive(field.name); err != nil {
			return hostedPlanLimits{}, err
		}
	}
	return limits, nil
}

// hostedPlanOffered is a plan checkout can sell: every limit set and a Stripe
// price configured.
func hostedPlanOffered(plan string) (hostedPlanLimits, bool) {
	limits, err := hostedPlanLimitsFor(plan)
	if err != nil || limits.PriceID == "" {
		return hostedPlanLimits{}, false
	}
	return limits, true
}

// hostedOfferedPlans is the catalogue: the plans checkout can sell, in order.
func hostedOfferedPlans() []hostedPlanLimits {
	var out []hostedPlanLimits
	for _, plan := range hostedSellablePlans {
		if limits, ok := hostedPlanOffered(plan); ok {
			out = append(out, limits)
		}
	}
	return out
}

// hostedSubscriptionPlan is the plan in force for a subscription on plan: its
// configured limits. A subscription on a plan this deployment has not
// configured (a template that dropped Team's values while a tenant still pays
// for Team) is metered against Hosted Starter's values, the lowest paid plan,
// and logged: the tenant keeps paid access and is never metered as unlimited
// or as Free. When Starter itself is not configured the fleet-wide values are
// read as before (hostedStarterPlanFromEnvironment).
func hostedSubscriptionPlan(plan string) *hostedPlan {
	if plan == "" {
		plan = hostedPlanStarter
	}
	limits, err := hostedPlanLimitsFor(plan)
	if err != nil && plan != hostedPlanStarter {
		log.Printf("[CSAAS-BILLING] Hosted plan %s is not configured (%v); metering its subscription against Hosted Starter", plan, err)
		limits, err = hostedPlanLimitsFor(hostedPlanStarter)
	}
	if err != nil {
		return hostedStarterPlanFromEnvironment()
	}
	return hostedPlanFromLimits(limits, hostedPlanSourceSubscription)
}

func hostedPlanFromLimits(limits hostedPlanLimits, source string) *hostedPlan {
	return &hostedPlan{
		Name:            limits.Name,
		Source:          source,
		MonthlyEvents:   limits.GovernedEvents,
		BurstPerMinute:  int(limits.BurstPerMinute),
		Cases:           limits.Cases,
		Seats:           limits.Seats,
		RetentionDays:   limits.RetentionDays,
		PriceUSDMonthly: limits.PriceUSDMonthly,
	}
}

// hostedGrantPlanShape fills the limits a grant does not carry (seats, cases,
// retention). A grant on a sellable plan (hosted_team, ...) has that plan's;
// an 'internal' grant is for AxonFlow's own team and has the largest
// configured plan's (Scale, else Team, else Starter). Its monthly events and
// burst are always its own.
func hostedGrantPlanShape(plan *hostedPlan) {
	order := []string{hostedPlanScale, hostedPlanTeam, hostedPlanStarter}
	if _, sellable := hostedPlanEnvs[plan.Name]; sellable {
		order = append([]string{plan.Name}, order...)
	}
	for _, name := range order {
		if limits, err := hostedPlanLimitsFor(name); err == nil {
			plan.Cases, plan.Seats, plan.RetentionDays = limits.Cases, limits.Seats, limits.RetentionDays
			return
		}
	}
}
