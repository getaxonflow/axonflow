// Copyright 2025 AxonFlow
// SPDX-License-Identifier: BUSL-1.1

package orchestrator

import (
	"axonflow/platform/shared/logger"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// PlanningEngine generates workflows from natural language queries
type PlanningEngine struct {
	llmRouter       LLMRouterInterface
	templates       map[string]*DomainTemplate
	registry        *AgentRegistry // Config-based agent registry (MAP 0.5)
	logger          *logger.Logger
	connectorRouter *ConnectorRouter  // Generic connector routing (MAP v1.0)
	pricingConfig   PlanCostEstimator // Cost estimation for plan steps
}

// PlanCostEstimator is the interface used by the planning engine to estimate costs.
// This avoids a direct dependency on the cost package.
type PlanCostEstimator interface {
	EstimateCost(provider, model string, estimatedTokensIn, estimatedTokensOut int) float64
}

// DomainTemplate provides hints for specific domains
type DomainTemplate struct {
	Domain      string
	CommonTasks []string
	Hints       string
}

// QueryAnalysis represents the analysis of a user query
type QueryAnalysis struct {
	Domain           string   `json:"domain"`
	Complexity       int      `json:"complexity"`
	RequiresParallel bool     `json:"requires_parallel"`
	SuggestedTasks   []string `json:"suggested_tasks"`
	Reasoning        string   `json:"reasoning"`
}

// PlanGenerationRequest encapsulates planning request
type PlanGenerationRequest struct {
	Query         string
	Domain        string // Optional hint: travel, healthcare, finance, generic
	ExecutionMode string // auto, parallel, sequential
	SkipLLM       bool   // Use deterministic heuristics/templates without contacting a provider.
	ClientID      string // Client identifier for multi-tenant logging
	RequestID     string // Request ID for tracing
	Context       map[string]interface{}
	// User and Client are the requester the plan is generated for. Their
	// organization's route rows bind the planner's LLM calls, which are still
	// made as the planner (#4249 row 5774077156, routePlannerCall).
	User   UserContext
	Client ClientContext
}

// NewPlanningEngine creates a new planning engine instance
func NewPlanningEngine(router LLMRouterInterface) *PlanningEngine {
	engine := &PlanningEngine{
		llmRouter: router,
		templates: make(map[string]*DomainTemplate),
		registry:  NewAgentRegistry(),
		logger:    logger.New("orchestrator"),
	}

	// Try to load agent configs from standard locations (MAP 0.5)
	configLoaded := engine.tryLoadAgentConfigs()

	if !configLoaded {
		// Fallback: Initialize hardcoded domain templates for backward compatibility
		engine.initializeTemplates()
		log.Printf("[PlanningEngine] Using hardcoded domain templates (no agent configs found)")
	}

	return engine
}

// NewPlanningEngineWithConfigDir creates a planning engine with configs from a specific directory
func NewPlanningEngineWithConfigDir(router LLMRouterInterface, configDir string) (*PlanningEngine, error) {
	engine := &PlanningEngine{
		llmRouter: router,
		templates: make(map[string]*DomainTemplate),
		registry:  NewAgentRegistry(),
		logger:    logger.New("orchestrator"),
	}

	if configDir != "" {
		if err := engine.registry.LoadFromDirectory(configDir); err != nil {
			return nil, fmt.Errorf("failed to load agent configs from %s: %w", configDir, err)
		}
		log.Printf("[PlanningEngine] Loaded %d domain configs from %s",
			len(engine.registry.ListDomains()), configDir)
	} else {
		// No config dir specified, use hardcoded templates
		engine.initializeTemplates()
	}

	return engine, nil
}

// tryLoadAgentConfigs attempts to load agent configurations from standard locations
func (e *PlanningEngine) tryLoadAgentConfigs() bool {
	// Standard config locations to check (in order of priority)
	configPaths := []string{
		os.Getenv("AXONFLOW_AGENT_CONFIG_DIR"), // Environment variable override
		"./agents",                             // Current directory
		"./platform/orchestrator/agents",       // Platform relative path
		"/etc/axonflow/agents",                 // System-wide config
	}

	for _, path := range configPaths {
		if path == "" {
			continue
		}

		// Check if directory exists
		if info, err := os.Stat(path); err == nil && info.IsDir() {
			if err := e.registry.LoadFromDirectory(path); err != nil {
				log.Printf("[PlanningEngine] Failed to load configs from %s: %v", path, err)
				continue
			}

			// Successfully loaded configs
			if !e.registry.IsEmpty() {
				log.Printf("[PlanningEngine] Loaded agent configs from %s: %v",
					path, e.registry.ListDomains())
				return true
			}
		}
	}

	return false
}

// ReloadAgentConfigs reloads agent configurations from the configured directory
// This can be called to pick up config changes without restarting
func (e *PlanningEngine) ReloadAgentConfigs() error {
	if e.registry == nil {
		return fmt.Errorf("agent registry not initialized")
	}

	if err := e.registry.Reload(); err != nil {
		return fmt.Errorf("failed to reload agent configs: %w", err)
	}

	log.Printf("[PlanningEngine] Reloaded agent configs: %v", e.registry.ListDomains())
	return nil
}

// GetAgentRegistry returns the agent registry for external access
func (e *PlanningEngine) GetAgentRegistry() *AgentRegistry {
	return e.registry
}

// SetPricingConfig sets the cost estimator used for plan cost estimation.
func (e *PlanningEngine) SetPricingConfig(pricing PlanCostEstimator) {
	e.pricingConfig = pricing
}

// SetConnectorRouter sets the generic connector router.
func (e *PlanningEngine) SetConnectorRouter(router *ConnectorRouter) {
	e.connectorRouter = router
}

// Initialize domain-specific templates
func (e *PlanningEngine) initializeTemplates() {
	// Travel domain
	e.templates["travel"] = &DomainTemplate{
		Domain: "travel",
		CommonTasks: []string{
			"flight-search",
			"hotel-search",
			"activities-search",
			"restaurant-recommendations",
			"transportation-planning",
		},
		Hints: "Travel planning typically involves independent research tasks that can be parallelized (flights, hotels, activities) followed by synthesis into an itinerary.",
	}

	// Healthcare domain
	e.templates["healthcare"] = &DomainTemplate{
		Domain: "healthcare",
		CommonTasks: []string{
			"symptom-analysis",
			"lab-result-review",
			"imaging-review",
			"specialist-consultation",
			"treatment-plan-generation",
		},
		Hints: "Medical diagnosis often requires sequential analysis where each step informs the next (symptoms → labs → imaging → diagnosis).",
	}

	// Finance domain
	e.templates["finance"] = &DomainTemplate{
		Domain: "finance",
		CommonTasks: []string{
			"market-data-analysis",
			"company-financials-review",
			"news-sentiment-analysis",
			"competitor-analysis",
			"risk-assessment",
		},
		Hints: "Financial analysis typically involves parallel data gathering (market data, news, financials) followed by synthesis into investment recommendations.",
	}

	// Generic domain (no specific hints)
	e.templates["generic"] = &DomainTemplate{
		Domain:      "generic",
		CommonTasks: []string{},
		Hints:       "Analyze the query to determine logical task breakdown and dependencies.",
	}
}

// getDomainTemplate returns the domain template, preferring registry configs over hardcoded templates
func (e *PlanningEngine) getDomainTemplate(domain string) *DomainTemplate {
	// First try registry-based configs (MAP 0.5)
	if e.registry != nil && !e.registry.IsEmpty() {
		if template := e.registry.GetDomainTemplateOrDefault(domain); template != nil {
			return template
		}
	}

	// Fallback to hardcoded templates
	if template, exists := e.templates[domain]; exists {
		return template
	}

	// Ultimate fallback to generic
	if template, exists := e.templates["generic"]; exists {
		return template
	}

	// Absolute fallback
	return &DomainTemplate{
		Domain:      "generic",
		CommonTasks: []string{"task-1", "task-2", "task-3"},
		Hints:       "Analyze the query to determine logical task breakdown and dependencies.",
	}
}

// getConfigSynthesisPrompt returns the synthesis prompt from config, if available
func (e *PlanningEngine) getConfigSynthesisPrompt(domain string) string {
	if e.registry != nil && !e.registry.IsEmpty() {
		return e.registry.GetSynthesisPrompt(domain)
	}
	return ""
}

// GeneratePlan creates a workflow from a natural language query
func (e *PlanningEngine) GeneratePlan(ctx context.Context, req PlanGenerationRequest) (*Workflow, error) {
	startTime := time.Now()
	clientID := req.ClientID
	requestID := req.RequestID

	e.logger.Info(clientID, requestID, "Generating plan", map[string]interface{}{
		"query":  req.Query,
		"domain": req.Domain,
	})

	// 1. Analyze query
	analysis, err := e.analyzeQuery(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("query analysis failed: %w", err)
	}

	e.logger.Debug(clientID, requestID, "Query analysis complete", map[string]interface{}{
		"domain":     analysis.Domain,
		"complexity": analysis.Complexity,
		"parallel":   analysis.RequiresParallel,
	})

	// 2. Generate workflow definition
	workflow, err := e.generateWorkflowDefinition(ctx, req, analysis)
	if err != nil {
		return nil, fmt.Errorf("workflow generation failed: %w", err)
	}

	// 3. Determine execution mode
	if req.ExecutionMode == "auto" {
		workflow = e.optimizeExecutionMode(workflow, analysis)
	} else {
		// User override
		e.applyExecutionMode(workflow, req.ExecutionMode)
	}

	// 4. Estimate cost for each step
	estimatedCost := e.estimatePlanCost(workflow)
	if estimatedCost > 0 {
		workflow.EstimatedCostUSD = &estimatedCost
	}

	elapsed := time.Since(startTime)
	e.logger.InfoWithDuration(clientID, requestID, "Plan generated", float64(elapsed.Milliseconds()), map[string]interface{}{
		"steps":              len(workflow.Spec.Steps),
		"estimated_cost_usd": estimatedCost,
	})

	return workflow, nil
}

// routePlannerCall applies the requester's route rows to one of the planner's
// LLM calls (applyLLMCallRoutes): the rows are selected for the requester's
// organization and user, while the call itself keeps the planner's identity.
// Plan generation used to reach any provider whatever the organization's rows
// allowed (#4249 row 5774077156).
//
// The content a row's condition reads is the requester's QUERY, as
// /api/v1/process presents it, not the prompt the call sends: that prompt
// wraps the query in the planner's own instructions, so a row conditioned on
// a word in those instructions would apply to every plan generation (R3 round
// 1, L7).
func (e *PlanningEngine) routePlannerCall(ctx context.Context, planReq PlanGenerationRequest, llmReq *OrchestratorRequest) error {
	presented := *llmReq
	presented.User, presented.Client = planReq.User, planReq.Client
	presented.Query = planReq.Query
	return applyLLMCallRoutes(ctx, presented, llmReq)
}

// Analyze query to determine decomposition strategy
func (e *PlanningEngine) analyzeQuery(ctx context.Context, planReq PlanGenerationRequest) (*QueryAnalysis, error) {
	query, domainHint := planReq.Query, planReq.Domain
	if planReq.SkipLLM {
		return e.heuristicAnalysis(query, domainHint), nil
	}
	// Get domain template - prefer registry configs over hardcoded templates
	template := e.getDomainTemplate(domainHint)

	// Build analysis prompt
	prompt := e.buildAnalysisPrompt(query, template)

	// Call LLM for analysis
	req := OrchestratorRequest{
		RequestID:   fmt.Sprintf("plan-analysis-%d", time.Now().Unix()),
		Query:       prompt,
		RequestType: "planning-analysis",
		User: UserContext{
			TenantID: "system",
		},
	}

	// A route refusal is returned, never answered by the heuristic fallback
	// below: that fallback is for a provider that failed, not for one the
	// organization's rows do not permit.
	if err := e.routePlannerCall(ctx, planReq, &req); err != nil {
		return nil, err
	}

	response, _, err := e.llmRouter.RouteRequest(ctx, req)
	if err != nil {
		// Fallback: Use heuristics when LLM is unavailable
		log.Printf("[PlanningEngine] LLM request failed, using heuristics: %v", err)
		return e.heuristicAnalysis(query, domainHint), nil
	}

	// Parse LLM response as JSON
	analysis, err := e.parseAnalysisResponse(response)
	if err != nil {
		// Fallback: Use heuristics
		log.Printf("[PlanningEngine] LLM analysis parsing failed, using heuristics: %v", err)
		return e.heuristicAnalysis(query, domainHint), nil
	}

	return analysis, nil
}

// Build prompt for query analysis
func (e *PlanningEngine) buildAnalysisPrompt(query string, template *DomainTemplate) string {
	return fmt.Sprintf(`You are a task planning AI. Analyze this query and return a JSON object with task decomposition analysis.

Query: "%s"

Domain: %s
%s

Common tasks for this domain: %v

Return a JSON object with this structure:
{
  "domain": "travel|healthcare|finance|generic",
  "complexity": <number 1-5 of subtasks>,
  "requires_parallel": <true if tasks are independent, false if sequential>,
  "suggested_tasks": ["task1", "task2", ...],
  "reasoning": "Brief explanation of decomposition strategy"
}

Respond ONLY with valid JSON, no additional text.`,
		query,
		template.Domain,
		template.Hints,
		template.CommonTasks)
}

// Parse LLM analysis response
func (e *PlanningEngine) parseAnalysisResponse(response interface{}) (*QueryAnalysis, error) {
	var responseStr string

	// Extract string from LLMResponse
	if llmResp, ok := response.(*LLMResponse); ok {
		responseStr = llmResp.Content
	} else if str, ok := response.(string); ok {
		responseStr = str
	} else {
		return nil, fmt.Errorf("unexpected response type")
	}

	// Try to extract JSON from response (LLM might add extra text)
	jsonStart := strings.Index(responseStr, "{")
	jsonEnd := strings.LastIndex(responseStr, "}")

	if jsonStart == -1 || jsonEnd == -1 {
		return nil, fmt.Errorf("no JSON found in response")
	}

	jsonStr := responseStr[jsonStart : jsonEnd+1]

	var analysis QueryAnalysis
	if err := json.Unmarshal([]byte(jsonStr), &analysis); err != nil {
		return nil, fmt.Errorf("JSON parsing failed: %w", err)
	}

	return &analysis, nil
}

// Heuristic analysis fallback (when LLM fails)
func (e *PlanningEngine) heuristicAnalysis(query string, domainHint string) *QueryAnalysis {
	query = strings.ToLower(query)

	analysis := &QueryAnalysis{
		Domain:           domainHint,
		Complexity:       3,    // Default moderate complexity
		RequiresParallel: true, // Default to parallel
		SuggestedTasks:   []string{"task-1", "task-2", "task-3"},
		Reasoning:        "Heuristic analysis (LLM unavailable)",
	}

	// Detect domain from keywords
	if strings.Contains(query, "trip") || strings.Contains(query, "flight") || strings.Contains(query, "hotel") {
		analysis.Domain = "travel"
		analysis.SuggestedTasks = []string{"flight-search", "hotel-search", "activities"}
	} else if strings.Contains(query, "diagnose") || strings.Contains(query, "symptom") || strings.Contains(query, "patient") {
		analysis.Domain = "healthcare"
		analysis.RequiresParallel = false // Healthcare often sequential
		analysis.SuggestedTasks = []string{"symptom-analysis", "diagnosis", "treatment-plan"}
	} else if strings.Contains(query, "invest") || strings.Contains(query, "stock") || strings.Contains(query, "market") {
		analysis.Domain = "finance"
		analysis.SuggestedTasks = []string{"market-data", "financials", "analysis"}
	}

	// Detect parallelism keywords
	if strings.Contains(query, "step by step") || strings.Contains(query, "then") || strings.Contains(query, "after") {
		analysis.RequiresParallel = false
	}

	return analysis
}

// Generate workflow definition from analysis
func (e *PlanningEngine) generateWorkflowDefinition(ctx context.Context, req PlanGenerationRequest, analysis *QueryAnalysis) (*Workflow, error) {
	if req.SkipLLM {
		return e.generateSyntheticWorkflow(req.Query, analysis), nil
	}

	// Build workflow generation prompt
	prompt := e.buildWorkflowPrompt(req.Query, analysis)

	// Call LLM for workflow generation
	llmReq := OrchestratorRequest{
		RequestID:   fmt.Sprintf("plan-workflow-%d", time.Now().Unix()),
		Query:       prompt,
		RequestType: "workflow-generation",
		User: UserContext{
			TenantID: "system",
		},
	}

	// As in analyzeQuery: a route refusal is returned, never answered by the
	// template fallback below.
	if err := e.routePlannerCall(ctx, req, &llmReq); err != nil {
		return nil, err
	}

	response, _, err := e.llmRouter.RouteRequest(ctx, llmReq)
	if err != nil {
		// Fallback: Generate basic workflow from analysis
		log.Printf("[PlanningEngine] LLM workflow generation failed, using template: %v", err)
		return e.generateTemplateWorkflow(req.Query, analysis), nil
	}

	// Parse workflow from LLM response
	workflow, err := e.parseWorkflowResponse(response, req, analysis)
	if err != nil {
		log.Printf("[PlanningEngine] Workflow parsing failed, using template: %v", err)
		return e.generateTemplateWorkflow(req.Query, analysis), nil
	}

	// Route steps to connectors via generic capability-based routing
	e.routeToConnectors(workflow, req.Query, req.ClientID, req.RequestID)

	// Fallback: if no generic router, use legacy Amadeus-specific routing for travel domain
	if e.connectorRouter == nil && analysis.Domain == "travel" {
		e.convertToAmadeusConnectorCalls(workflow, req.Query, req.ClientID, req.RequestID)
	}

	// Enhance synthesis steps with domain-specific detailed prompts
	e.enhanceSynthesisSteps(workflow, req.Query, analysis.Domain)

	return workflow, nil
}

// generateSyntheticWorkflow produces a provider-free plan for the authenticated
// synthetic path. Its function-call step still passes through the MAP step gate,
// but execution is local and deterministic instead of waiting on an upstream LLM.
func (e *PlanningEngine) generateSyntheticWorkflow(query string, analysis *QueryAnalysis) *Workflow {
	return &Workflow{
		APIVersion: "v1",
		Kind:       "Workflow",
		Metadata: WorkflowMetadata{
			Name:        "synthetic-governance-probe",
			Description: fmt.Sprintf("Synthetic governance probe for: %s", query),
			Version:     "1.0",
			Tags:        []string{analysis.Domain, "synthetic"},
		},
		Spec: WorkflowSpec{
			Timeout: "30s",
			Retries: 0,
			Steps: []WorkflowStep{{
				Name:     "synthetic-governance-probe",
				Type:     "function-call",
				Function: "synthetic-governance-probe",
				Prompt:   query,
			}},
			Output: map[string]string{},
		},
	}
}

// Build workflow generation prompt
func (e *PlanningEngine) buildWorkflowPrompt(query string, analysis *QueryAnalysis) string {
	return fmt.Sprintf(`You are a workflow designer AI. Generate a structured workflow for this query.

Query: "%s"

Analysis:
- Domain: %s
- Complexity: %d tasks
- Execution: %s
- Suggested Tasks: %v

Generate a workflow with these steps (respond ONLY with valid JSON):
{
  "apiVersion": "v1",
  "kind": "Workflow",
  "metadata": {
    "name": "auto-generated-plan",
    "description": "Auto-generated from query",
    "version": "1.0"
  },
  "spec": {
    "steps": [
      {
        "name": "task-name",
        "type": "llm-call",
        "prompt": "Detailed prompt for this task",
        "execution_mode": "parallel|sequential"
      }
    ],
    "output": {
      "final_result": "{{steps.synthesize-results.output.response}}"
    }
  }
}

Create %d steps. Add a final step named "synthesize-results" (type: llm-call) to combine all previous results into a comprehensive, detailed response.`,
		query,
		analysis.Domain,
		analysis.Complexity,
		map[bool]string{true: "parallel", false: "sequential"}[analysis.RequiresParallel],
		analysis.SuggestedTasks,
		analysis.Complexity)
}

// Parse workflow from LLM response
func (e *PlanningEngine) parseWorkflowResponse(response interface{}, req PlanGenerationRequest, analysis *QueryAnalysis) (*Workflow, error) {
	var responseStr string

	// Extract string from LLMResponse
	if llmResp, ok := response.(*LLMResponse); ok {
		responseStr = llmResp.Content
	} else if str, ok := response.(string); ok {
		responseStr = str
	} else {
		return nil, fmt.Errorf("unexpected response type")
	}

	// Extract JSON
	jsonStart := strings.Index(responseStr, "{")
	jsonEnd := strings.LastIndex(responseStr, "}")

	if jsonStart == -1 || jsonEnd == -1 {
		return nil, fmt.Errorf("no JSON in response")
	}

	jsonStr := responseStr[jsonStart : jsonEnd+1]

	var workflow Workflow
	if err := json.Unmarshal([]byte(jsonStr), &workflow); err != nil {
		return nil, fmt.Errorf("workflow JSON parsing failed: %w", err)
	}

	// Validate workflow
	if len(workflow.Spec.Steps) == 0 {
		return nil, fmt.Errorf("workflow has no steps")
	}

	return &workflow, nil
}

// Generate template workflow (fallback when LLM fails)
func (e *PlanningEngine) generateTemplateWorkflow(query string, analysis *QueryAnalysis) *Workflow {
	workflow := &Workflow{
		APIVersion: "v1",
		Kind:       "Workflow",
		Metadata: WorkflowMetadata{
			Name:        "auto-generated-plan",
			Description: fmt.Sprintf("Auto-generated plan for: %s", query),
			Version:     "1.0",
			Tags:        []string{analysis.Domain, "auto-generated"},
		},
		Spec: WorkflowSpec{
			Timeout: "5m",
			Retries: 1,
			Steps:   make([]WorkflowStep, 0),
			Output:  map[string]string{},
		},
	}

	// Check if Amadeus API is configured
	amadeusConfigured := e.isAmadeusConfigured()

	// Create steps based on suggested tasks
	for i, taskName := range analysis.SuggestedTasks {
		step := e.createTaskStep(taskName, query, analysis.Domain, amadeusConfigured)
		workflow.Spec.Steps = append(workflow.Spec.Steps, step)

		// Limit to complexity count
		if i+1 >= analysis.Complexity {
			break
		}
	}

	// Add synthesis step with domain-aware prompt
	synthesisPrompt := e.buildSynthesisPrompt(query, analysis.Domain)
	synthesisStep := WorkflowStep{
		Name:      "synthesize-results",
		Type:      "llm-call", // Use LLM to actually synthesize results
		Prompt:    synthesisPrompt,
		Timeout:   "30s",
		MaxTokens: 4000, // Allow longer responses for detailed itineraries
	}
	workflow.Spec.Steps = append(workflow.Spec.Steps, synthesisStep)

	// Set output template
	workflow.Spec.Output["final_result"] = "{{steps.synthesize-results.output.response}}"

	return workflow
}

// Build domain-specific synthesis prompt
func (e *PlanningEngine) buildSynthesisPrompt(query string, domain string) string {
	// First check for config-based synthesis prompt (MAP 0.5)
	if configPrompt := e.getConfigSynthesisPrompt(domain); configPrompt != "" {
		// Use Go text/template style variable substitution
		return strings.ReplaceAll(configPrompt, "{{.query}}", query)
	}

	// Fallback to hardcoded prompts for backward compatibility
	switch domain {
	case "travel":
		return fmt.Sprintf(`You are a travel planning assistant. Based on the research from previous steps, create a COMPLETE trip plan for: %s

IMPORTANT: Create a detailed sample itinerary with realistic estimates. Do NOT ask clarifying questions or mention limitations about real-time data. Generate the plan directly using typical prices and popular options for this destination.

Your response MUST include ALL of these sections:

1. **Flights**
   - Outbound flight: Airline, flight number, departure time, arrival time, estimated price
   - Return flight: Airline, flight number, departure time, arrival time, estimated price
   - Example: "Lufthansa LH1234, Depart 10:30 AM, Arrive 1:45 PM, ~$450"

2. **Hotels** (provide 2-3 options)
   - Hotel name, location/neighborhood, star rating
   - Nightly rate and total cost for the stay
   - Key amenities (WiFi, breakfast, pool, etc.)
   - Example: "Hotel Arts Barcelona - Beachfront, 5-star, $280/night x 3 nights = $840"

3. **Day-by-Day Itinerary** (for EACH day)
   - Morning (9 AM - 12 PM): Specific attraction with address
   - Lunch (12 PM - 2 PM): Restaurant recommendation with cuisine type
   - Afternoon (2 PM - 6 PM): Activities with entry fees
   - Evening (6 PM - 10 PM): Dinner spot and evening activity
   - Example: "Day 1 Morning: Sagrada Familia, Carrer de Mallorca 401, €26 entry"

4. **Activities & Attractions**
   - Must-see landmarks with entry fees
   - Local experiences (cooking class, bike tour, etc.) with prices
   - Transportation options (metro pass: $X, taxi estimates)

5. **Budget Summary**
   - Flights: $X
   - Hotels: $X (breakdown per night)
   - Activities/Entry Fees: $X
   - Food (estimated per day): $X
   - Transportation: $X
   - **TOTAL ESTIMATED COST: $X**

Format as a complete, actionable itinerary. Use specific names, addresses, prices, and times. Make it look professional and ready to use.`, query)

	case "healthcare":
		return fmt.Sprintf(`Based on the clinical data and research from all previous steps, provide a comprehensive medical analysis for: %s

Include:
- Patient assessment summary
- Recommended treatments with dosages and timing
- Expected outcomes and timelines
- Follow-up care plan
- Risk factors and monitoring needs

Be specific and clinically detailed.`, query)

	case "finance":
		return fmt.Sprintf(`Based on the market data and analysis from all previous steps, provide investment recommendations for: %s

Include:
- Investment thesis with supporting data
- Specific asset recommendations with allocations
- Risk analysis and mitigation strategies
- Expected returns and timeframes
- Action items with priorities

Be specific with numbers, tickers, and percentages.`, query)

	default:
		// Generic synthesis
		return fmt.Sprintf(`Synthesize the results from all previous steps into a comprehensive answer for: %s

Provide:
- Clear summary of findings
- Specific recommendations with details
- Action items with priorities
- Any relevant data, metrics, or numbers
- Next steps

Be specific and actionable.`, query)
	}
}

// Enhance synthesis steps with domain-specific detailed prompts
func (e *PlanningEngine) enhanceSynthesisSteps(workflow *Workflow, query string, domain string) {
	if workflow == nil {
		return
	}

	detailedPrompt := e.buildSynthesisPrompt(query, domain)
	enhancedCount := 0

	// Loop through all workflow steps
	for i := range workflow.Spec.Steps {
		step := &workflow.Spec.Steps[i]
		stepNameLower := strings.ToLower(step.Name)

		// Detect synthesis-related steps by name patterns
		if strings.Contains(stepNameLower, "synthesize") ||
			strings.Contains(stepNameLower, "combine") ||
			strings.Contains(stepNameLower, "final") ||
			strings.Contains(stepNameLower, "aggregate") ||
			strings.Contains(stepNameLower, "merge") ||
			strings.Contains(stepNameLower, "summary") {

			// Replace generic prompt with detailed domain-specific prompt
			log.Printf("[PlanningEngine] Enhancing synthesis step '%s' with detailed %s domain prompt", step.Name, domain)
			step.Prompt = detailedPrompt
			enhancedCount++
		}
	}

	if enhancedCount > 0 {
		log.Printf("[PlanningEngine] Enhanced %d synthesis step(s) with detailed prompts", enhancedCount)
	}
}

// Create a task step with appropriate type based on available APIs
func (e *PlanningEngine) createTaskStep(taskName string, query string, domain string, amadeusConfigured bool) WorkflowStep {
	// MCP v0.2: Use connectors for travel queries when available
	if domain == "travel" {
		// Check if this is a flight or hotel search task
		if strings.Contains(strings.ToLower(taskName), "flight") {
			// Use Amadeus connector for flight search
			return WorkflowStep{
				Name:       taskName,
				Type:       "connector-call",
				Connector:  "amadeus-travel",
				Operation:  "query",
				Statement:  "search_flights",
				Parameters: e.extractFlightParameters(query),
				Timeout:    "30s",
			}
		} else if strings.Contains(strings.ToLower(taskName), "hotel") {
			// Use Amadeus connector for hotel search
			return WorkflowStep{
				Name:       taskName,
				Type:       "connector-call",
				Connector:  "amadeus-travel",
				Operation:  "query",
				Statement:  "search_hotels",
				Parameters: e.extractHotelParameters(query),
				Timeout:    "30s",
			}
		}
	}

	// Fall back to LLM calls for other queries
	taskPrompt := e.buildTaskPrompt(taskName, query, domain)
	return WorkflowStep{
		Name:    taskName,
		Type:    "llm-call",
		Prompt:  taskPrompt,
		Timeout: "30s",
	}
}

// routeToConnectors uses the generic capability-based connector router to convert
// eligible LLM-call steps to connector-call steps. This replaces the Amadeus-specific
// routing for any domain with registered connectors.
func (e *PlanningEngine) routeToConnectors(workflow *Workflow, query, clientID, requestID string) {
	if e.connectorRouter == nil || workflow == nil {
		return
	}

	convertedCount := 0
	for i := range workflow.Spec.Steps {
		step := &workflow.Spec.Steps[i]
		if step.Type != "llm-call" {
			continue
		}

		// Enterprise mode supports fallback chains; community uses single best match
		useEnterpriseFallback := !isCommunityMode()

		if useEnterpriseFallback {
			matches := e.connectorRouter.FindAllMatches(step.Name, query)
			if len(matches) > 0 {
				match := matches[0] // Primary connector
				e.logger.Info(clientID, requestID, "Routing step to connector (enterprise, fallback chain available)", map[string]interface{}{
					"step_name": step.Name,
					"connector": match.Connector,
					"operation": match.Operation,
					"domain":    match.Domain,
					"fallbacks": len(matches) - 1,
				})
				e.applyConnectorMatch(step, &match, query)
				convertedCount++
			}
		} else {
			match := e.connectorRouter.FindBestMatch(step.Name, query)
			if match != nil {
				e.logger.Info(clientID, requestID, "Routing step to connector (community)", map[string]interface{}{
					"step_name": step.Name,
					"connector": match.Connector,
					"operation": match.Operation,
					"domain":    match.Domain,
				})
				e.applyConnectorMatch(step, match, query)
				convertedCount++
			}
		}
	}

	if convertedCount > 0 {
		e.logger.Info(clientID, requestID, "Generic connector routing complete", map[string]interface{}{
			"converted_steps": convertedCount,
		})
	}
}

// applyConnectorMatch converts an LLM-call step to a connector-call step.
func (e *PlanningEngine) applyConnectorMatch(step *WorkflowStep, match *ConnectorMatch, query string) {
	step.Type = "connector-call"
	step.Connector = match.Connector
	step.Operation = "query"
	step.Statement = match.Operation
	step.Timeout = "30s"

	// Extract parameters based on the operation type
	if strings.Contains(match.Operation, "flight") {
		step.Parameters = e.extractFlightParameters(query)
	} else if strings.Contains(match.Operation, "hotel") {
		step.Parameters = e.extractHotelParameters(query)
	} else {
		step.Parameters = map[string]interface{}{"query": query}
	}

	// Clear LLM-specific fields
	step.Prompt = ""
	step.MaxTokens = 0
}

// Convert LLM-generated flight/hotel steps to Amadeus connector-calls
// Deprecated: Use routeToConnectors with a ConnectorRouter instead.
func (e *PlanningEngine) convertToAmadeusConnectorCalls(workflow *Workflow, query, clientID, requestID string) {
	if workflow == nil {
		return
	}

	convertedCount := 0

	// Loop through all workflow steps
	for i := range workflow.Spec.Steps {
		step := &workflow.Spec.Steps[i]
		stepNameLower := strings.ToLower(step.Name)

		// Only convert llm-call steps (API steps already have correct type)
		if step.Type != "llm-call" {
			continue
		}

		// Check if this is a flight search step
		if strings.Contains(stepNameLower, "flight") {
			e.logger.Info(clientID, requestID, "Converting step to Amadeus connector-call (flights)", map[string]interface{}{
				"step_name":     step.Name,
				"original_type": "llm-call",
				"new_type":      "connector-call",
				"connector":     "amadeus-travel",
				"operation":     "search_flights",
			})
			step.Type = "connector-call"
			step.Connector = "amadeus-travel"
			step.Operation = "query"
			step.Statement = "search_flights"
			step.Parameters = e.extractFlightParameters(query)
			step.Timeout = "30s"
			// Clear LLM-specific fields
			step.Prompt = ""
			step.MaxTokens = 0
			convertedCount++
		} else if strings.Contains(stepNameLower, "hotel") {
			e.logger.Info(clientID, requestID, "Converting step to Amadeus connector-call (hotels)", map[string]interface{}{
				"step_name":     step.Name,
				"original_type": "llm-call",
				"new_type":      "connector-call",
				"connector":     "amadeus-travel",
				"operation":     "search_hotels",
			})
			step.Type = "connector-call"
			step.Connector = "amadeus-travel"
			step.Operation = "query"
			step.Statement = "search_hotels"
			step.Parameters = e.extractHotelParameters(query)
			step.Timeout = "30s"
			// Clear LLM-specific fields
			step.Prompt = ""
			step.MaxTokens = 0
			convertedCount++
		}
	}

	if convertedCount > 0 {
		e.logger.Info(clientID, requestID, "Amadeus connector conversion complete", map[string]interface{}{
			"converted_steps": convertedCount,
			"query":           query,
		})
	}
}

// Build task-specific prompts
func (e *PlanningEngine) buildTaskPrompt(taskName string, query string, domain string) string {
	switch domain {
	case "travel":
		switch taskName {
		case "flight-search", "search-flights":
			return fmt.Sprintf(`Search for flights for: %s

Provide specific flight options including:
- Departure and arrival times
- Airlines and flight numbers
- Prices in USD
- Duration and layovers
- At least 2-3 options at different price points

Format as a clear list with all details.`, query)

		case "hotel-search", "search-hotels":
			return fmt.Sprintf(`Search for hotels for: %s

Provide specific hotel recommendations including:
- Hotel names and locations
- Star ratings
- Nightly rates in USD
- Key amenities (WiFi, breakfast, gym, etc.)
- Distance from city center
- At least 2-3 options at different price points

Format as a clear list with all details.`, query)

		case "activities", "activity-search":
			return fmt.Sprintf(`Find activities and attractions for: %s

Provide specific recommendations including:
- Activity/attraction names
- Locations and how to get there
- Entry fees/costs in USD
- Best times to visit
- Duration needed
- Insider tips

Format as a clear list with all details.`, query)

		default:
			return fmt.Sprintf(`Perform %s for: %s

Provide specific, actionable information with details like names, locations, prices, and times where applicable.`, taskName, query)
		}

	case "healthcare":
		return fmt.Sprintf(`Perform %s for: %s

Provide specific clinical information including:
- Relevant medical data
- Treatment options with dosages
- Expected outcomes
- Monitoring requirements
- Risk factors

Be clinically specific.`, taskName, query)

	case "finance":
		return fmt.Sprintf(`Perform %s for: %s

Provide specific financial analysis including:
- Relevant market data
- Specific recommendations with allocations
- Risk analysis
- Expected returns
- Action items

Be specific with numbers and tickers.`, taskName, query)

	default:
		return fmt.Sprintf(`Perform %s for: %s

Provide specific, detailed information with actionable recommendations.`, taskName, query)
	}
}

// isAmadeusConfigured checks if Amadeus API credentials are configured.
// Also returns true if a connector router has a travel capability registered.
func (e *PlanningEngine) isAmadeusConfigured() bool {
	// Check generic router first
	if e.connectorRouter != nil {
		for _, cap := range e.connectorRouter.ListCapabilities() {
			if cap.Domain == "travel" {
				return true
			}
		}
	}
	// Fallback to env var check
	apiKey := os.Getenv("AMADEUS_API_KEY")
	apiSecret := os.Getenv("AMADEUS_API_SECRET")
	return apiKey != "" && apiSecret != ""
}

// Optimize execution mode based on analysis
func (e *PlanningEngine) optimizeExecutionMode(workflow *Workflow, analysis *QueryAnalysis) *Workflow {
	// If analysis suggests parallel and tasks are independent
	if analysis.RequiresParallel {
		// Mark all steps except last (synthesis) as parallel
		for i := range workflow.Spec.Steps {
			if i < len(workflow.Spec.Steps)-1 {
				// Add execution_mode hint (not part of WorkflowStep yet, but can be in context)
				workflow.Spec.Steps[i].Timeout = "30s" // Ensure timeout for parallel
			}
		}
	}

	return workflow
}

// applyExecutionMode applies the user-specified execution mode to a workflow
func (e *PlanningEngine) applyExecutionMode(workflow *Workflow, mode string) {
	if workflow == nil || len(workflow.Spec.Steps) == 0 {
		return
	}

	log.Printf("[PlanningEngine] Applying execution mode: %s", logger.Sanitize(mode))

	switch mode {
	case "sequential":
		// Mark all steps as sequential — no parallelism
		// Nothing special to do; the executor will run them sequentially
		// when enableParallel=false

	case "parallel":
		// Mark all non-synthesis steps as parallel-eligible
		// Ensure timeouts are set for parallel execution
		for i := range workflow.Spec.Steps {
			if workflow.Spec.Steps[i].Timeout == "" {
				workflow.Spec.Steps[i].Timeout = "30s"
			}
		}

	case "balanced":
		e.applyBalancedMode(workflow)

	case "confirm", "step":
		// These are handled at execution time by WCP gates (Phase 3a)
		// Store the mode as metadata for the executor
		log.Printf("[PlanningEngine] Execution mode '%s' will be handled by WCP gates at execution time", mode)

	default:
		// "auto" or unknown — let optimizeExecutionMode handle it
		log.Printf("[PlanningEngine] Unknown or auto mode: %s", logger.Sanitize(mode))
	}
}

// applyBalancedMode applies balanced execution: I/O-bound connector-calls run in parallel,
// LLM-calls run sequentially to respect rate limits, synthesis step always last.
func (e *PlanningEngine) applyBalancedMode(workflow *Workflow) {
	if workflow == nil || len(workflow.Spec.Steps) == 0 {
		return
	}

	log.Printf("[PlanningEngine] Applying balanced mode to %d steps", len(workflow.Spec.Steps))

	// Tag connector-call steps for parallel execution and
	// LLM-call steps for sequential execution. The executor
	// uses this information via groupStepsForBalancedExecution.
	for i := range workflow.Spec.Steps {
		step := &workflow.Spec.Steps[i]
		if step.Type == "connector-call" {
			// I/O-bound steps get parallel-eligible timeout
			if step.Timeout == "" {
				step.Timeout = "30s"
			}
		}
	}
}

// StepCostEstimate represents the cost estimate for a single workflow step.
type StepCostEstimate struct {
	StepName           string  `json:"step_name"`
	Provider           string  `json:"provider"`
	Model              string  `json:"model"`
	EstimatedTokensIn  int     `json:"estimated_tokens_in"`
	EstimatedTokensOut int     `json:"estimated_tokens_out"`
	EstimatedCostUSD   float64 `json:"estimated_cost_usd"`
}

// CostEstimateResult represents the full cost estimation for a workflow.
type CostEstimateResult struct {
	EstimatedCostUSD float64            `json:"estimated_cost_usd"`
	Currency         string             `json:"currency"`
	Breakdown        []StepCostEstimate `json:"breakdown,omitempty"`
}

// estimatePlanCost calculates an estimated cost for all LLM steps in the workflow.
// Connector-call steps are treated as zero cost (no LLM tokens consumed).
// Returns 0 if no pricing config is set.
func (e *PlanningEngine) estimatePlanCost(workflow *Workflow) float64 {
	result := e.EstimatePlanCost(workflow)
	return result.EstimatedCostUSD
}

// estimateStepTokens calculates per-step token estimates using available step data.
// If the step has a Prompt, input tokens are estimated as charCount/4 + overhead,
// where charCount is the Unicode character (rune) count, not the byte length.
// If the step has an Output schema, its serialized JSON size is added to input tokens.
// If the step has MaxTokens set, that value is used for output tokens.
// Falls back to 1000/500 when no data is available.
func estimateStepTokens(step WorkflowStep) (tokensIn, tokensOut int) {
	const defaultTokensIn = 1000
	const defaultTokensOut = 500
	const overhead = 50

	if step.Prompt != "" {
		tokensIn = utf8.RuneCountInString(step.Prompt)/4 + overhead
	} else {
		tokensIn = defaultTokensIn
	}

	if step.Output != nil {
		outputJSON, err := json.Marshal(step.Output)
		if err == nil {
			tokensIn += len(outputJSON) / 4
		}
	}

	if step.MaxTokens > 0 {
		tokensOut = step.MaxTokens
	} else {
		tokensOut = defaultTokensOut
	}

	return tokensIn, tokensOut
}

// EstimatePlanCost calculates a detailed cost estimate with per-step breakdown.
// Connector-call steps are treated as zero cost (no LLM tokens consumed).
func (e *PlanningEngine) EstimatePlanCost(workflow *Workflow) *CostEstimateResult {
	result := &CostEstimateResult{Currency: "USD"}

	if e.pricingConfig == nil || workflow == nil {
		return result
	}

	// Determine the default provider from LLM router status.
	defaultProvider := "openai"
	defaultModel := "gpt-4o"
	if e.llmRouter != nil {
		status := e.llmRouter.GetProviderStatus()
		for name, s := range status {
			if s.Healthy {
				defaultProvider = name
				break
			}
		}
	}

	for _, step := range workflow.Spec.Steps {
		if step.Type == "connector-call" {
			continue
		}

		provider := step.Provider
		if provider == "" {
			provider = defaultProvider
		}
		model := step.Model
		if model == "" {
			model = defaultModel
		}

		tokensIn, tokensOut := estimateStepTokens(step)
		stepCost := e.pricingConfig.EstimateCost(provider, model, tokensIn, tokensOut)
		result.EstimatedCostUSD += stepCost
		result.Breakdown = append(result.Breakdown, StepCostEstimate{
			StepName:           step.Name,
			Provider:           provider,
			Model:              model,
			EstimatedTokensIn:  tokensIn,
			EstimatedTokensOut: tokensOut,
			EstimatedCostUSD:   stepCost,
		})
	}

	return result
}

// IsHealthy checks if planning engine is operational
func (e *PlanningEngine) IsHealthy() bool {
	return e.llmRouter != nil && e.llmRouter.IsHealthy()
}

// extractFlightParameters extracts parameters from query for Amadeus flight search
// Enhanced with better pattern matching and validation
func (e *PlanningEngine) extractFlightParameters(query string) map[string]interface{} {
	params := make(map[string]interface{})
	queryLower := strings.ToLower(query)
	words := strings.Fields(query)

	// Pattern 1: "from ORIGIN to DESTINATION"
	if strings.Contains(queryLower, " from ") && strings.Contains(queryLower, " to ") {
		fromIdx := strings.Index(queryLower, " from ")
		toIdx := strings.Index(queryLower, " to ")

		if fromIdx < toIdx {
			// Extract origin (between "from" and "to")
			originText := query[fromIdx+6 : toIdx]
			if origin := e.extractLocation(originText); origin != "" {
				params["origin"] = origin
			}
		}

		// Extract destination (after "to")
		destText := query[toIdx+4:]
		if dest := e.extractLocation(destText); dest != "" {
			params["destination"] = dest
		}
	} else if strings.Contains(queryLower, " to ") {
		// Pattern 2: "DESTINATION trip" or "trip to DESTINATION"
		toIdx := strings.Index(queryLower, " to ")
		destText := query[toIdx+4:]
		if dest := e.extractLocation(destText); dest != "" {
			params["destination"] = dest
		}
	} else {
		// Pattern 3: Just a city name (e.g., "Paris 3 days trip")
		for _, word := range words {
			if len(word) > 2 {
				// Check if it's a known city
				if e.isKnownCity(strings.ToLower(word)) {
					params["destination"] = word
					break
				}
			}
		}
	}

	// Extract number of days
	for i, word := range words {
		wordLower := strings.ToLower(word)
		if wordLower == "day" || wordLower == "days" {
			if i > 0 {
				// Try to parse number before "days"
				if days := e.parseNumber(words[i-1]); days > 0 {
					params["days"] = days
					// Calculate departure date (tomorrow) and return date
					params["departure_date"] = time.Now().AddDate(0, 0, 1).Format("2006-01-02")
					// Don't set return date for Amadeus - one-way search is faster
				}
			}
		}
	}

	// Extract number of adults/people
	for i, word := range words {
		wordLower := strings.ToLower(word)
		if wordLower == "adult" || wordLower == "adults" || wordLower == "people" || wordLower == "person" {
			if i > 0 {
				if adults := e.parseNumber(words[i-1]); adults > 0 {
					params["adults"] = adults
				}
			}
		}
	}

	// Set smart defaults
	if _, ok := params["origin"]; !ok {
		// Try to infer from common patterns
		params["origin"] = "NYC" // Default origin
	}
	if _, ok := params["destination"]; !ok {
		params["destination"] = "PAR" // Fallback to Paris
	}
	if _, ok := params["departure_date"]; !ok {
		params["departure_date"] = time.Now().AddDate(0, 0, 7).Format("2006-01-02") // 1 week from now
	}
	if _, ok := params["adults"]; !ok {
		params["adults"] = 1
	}

	params["max"] = 5 // Always limit results

	// The parameters' NAMES and the query's LENGTH, never their text (#4710):
	// both are taken from the prompt.
	names := make([]string, 0, len(params))
	for k := range params {
		names = append(names, k)
	}
	sort.Strings(names)
	log.Printf("[PlanningEngine] Extracted flight params %v from a query of length %d", names, len(query))
	return params
}

// extractLocation extracts a city/airport name from text
func (e *PlanningEngine) extractLocation(text string) string {
	text = strings.TrimSpace(text)
	words := strings.Fields(text)

	if len(words) == 0 {
		return ""
	}

	// Take first word (usually the city name)
	location := words[0]

	// Remove common words
	commonWords := []string{"for", "with", "in", "on", "at", "trip", "and", "budget", "moderate", "cheap", "luxury"}
	locationLower := strings.ToLower(location)
	for _, common := range commonWords {
		if locationLower == common {
			return ""
		}
	}

	// Clean punctuation
	location = strings.Trim(location, ".,!?;:")

	return location
}

// isKnownCity checks if a word is a known city
func (e *PlanningEngine) isKnownCity(city string) bool {
	knownCities := map[string]bool{
		"paris": true, "london": true, "amsterdam": true, "barcelona": true,
		"rome": true, "berlin": true, "madrid": true, "lisbon": true,
		"tokyo": true, "singapore": true, "bangkok": true, "seoul": true,
		"dubai": true, "sydney": true, "melbourne": true, "auckland": true,
		"nyc": true, "chicago": true, "miami": true, "toronto": true,
		"york": true, "angeles": true, "francisco": true,
	}
	return knownCities[city]
}

// parseNumber extracts a number from a string
func (e *PlanningEngine) parseNumber(s string) int {
	// Try direct conversion
	if num, err := strconv.Atoi(s); err == nil && num > 0 {
		return num
	}

	// Try word to number conversion
	wordToNum := map[string]int{
		"one": 1, "two": 2, "three": 3, "four": 4, "five": 5,
		"six": 6, "seven": 7, "eight": 8, "nine": 9, "ten": 10,
	}
	if num, ok := wordToNum[strings.ToLower(s)]; ok {
		return num
	}

	return 0
}

// knownCityCodes maps city names (lowercase) to IATA city codes.
var knownCityCodes = map[string]string{
	"paris": "PAR", "london": "LON", "new york": "NYC", "tokyo": "TYO",
	"singapore": "SIN", "mumbai": "BOM", "delhi": "DEL", "bangalore": "BLR",
	"dubai": "DXB", "hong kong": "HKG", "sydney": "SYD", "berlin": "BER",
	"amsterdam": "AMS", "san francisco": "SFO", "los angeles": "LAX",
	"chicago": "CHI", "miami": "MIA", "bangkok": "BKK", "seoul": "ICN",
	"shanghai": "SHA", "beijing": "PEK", "rome": "ROM", "madrid": "MAD",
	"barcelona": "BCN", "zurich": "ZRH", "vienna": "VIE", "prague": "PRG",
	"istanbul": "IST", "cairo": "CAI", "nairobi": "NBO", "lagos": "LOS",
	"toronto": "YTO", "vancouver": "YVR", "mexico city": "MEX",
	"sao paulo": "SAO", "buenos aires": "BUE", "lima": "LIM",
}

// knownIATACodes is the set of valid IATA codes from knownCityCodes (for fallback matching).
var knownIATACodes map[string]bool

func init() {
	knownIATACodes = make(map[string]bool, len(knownCityCodes))
	for _, code := range knownCityCodes {
		knownIATACodes[code] = true
	}
}

// extractHotelParameters extracts parameters from query for Amadeus hotel search
func (e *PlanningEngine) extractHotelParameters(query string) map[string]interface{} {
	params := make(map[string]interface{})
	queryLower := strings.ToLower(query)

	// First try to match known city names (case-insensitive)
	for city, code := range knownCityCodes {
		if strings.Contains(queryLower, city) {
			params["city_code"] = code
			break
		}
	}

	// Fallback: check for 3-letter uppercase words that match a known IATA code
	if _, ok := params["city_code"]; !ok {
		words := strings.Fields(query)
		for _, word := range words {
			upper := strings.ToUpper(strings.Trim(word, ".,!?;:"))
			if len(upper) == 3 && knownIATACodes[upper] {
				params["city_code"] = upper
				break
			}
		}
	}

	if _, ok := params["city_code"]; !ok {
		params["city_code"] = "PAR" // Default to Paris
	}

	// Set check-in/check-out dates
	params["check_in"] = time.Now().AddDate(0, 0, 7).Format("2006-01-02")   // 1 week from now
	params["check_out"] = time.Now().AddDate(0, 0, 10).Format("2006-01-02") // 10 days from now

	return params
}
