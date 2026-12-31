// The built-in report templates. Each outcome in js/state.js names the one it suggests. The record with
// "layer": "escalation" goes on top of any of them. "part" names come from PARTS in js/record.js.
totaltriageData('report-templates', {
  "schemaVersion": 1,
  "reportTemplates": [
    {
      "id": "tp-malicious",
      "name": "True positive, malicious",
      "format": "markdown",
      "sections": [
        { "part": "summary", "title": "Summary" },
        { "part": "outcome", "title": "Conclusion" },
        { "part": "impact", "title": "Impact and scope" },
        { "part": "actions", "title": "Actions taken" },
        { "part": "open-actions", "title": "Still open" },
        { "part": "recommendations", "title": "Recommendations" },
        { "part": "entities", "title": "Entities" },
        { "part": "timeline", "title": "Timeline (UTC)" },
        { "part": "findings", "title": "Findings" },
        { "part": "assumptions", "title": "Assumptions" },
        { "part": "gaps", "title": "Gaps and skipped checks" },
        { "part": "alert", "title": "Alert details" },
        { "part": "notes", "title": "Notes" }
      ]
    },
    {
      "id": "tp-benign",
      "name": "True positive, benign",
      "format": "markdown",
      "sections": [
        { "part": "summary", "title": "Summary" },
        { "part": "outcome", "title": "Conclusion" },
        { "part": "authorization", "title": "Business reason" },
        { "part": "findings", "title": "Findings" },
        { "part": "assumptions", "title": "Assumptions" },
        { "part": "gaps", "title": "Gaps and skipped checks" },
        { "part": "entities", "title": "Entities" },
        { "part": "timeline", "title": "Timeline (UTC)" },
        { "part": "actions", "title": "Actions taken" },
        { "part": "open-actions", "title": "Still open" },
        { "part": "recommendations", "title": "Recommendations" },
        { "part": "alert", "title": "Alert details" },
        { "part": "notes", "title": "Notes" }
      ]
    },
    {
      "id": "false-positive",
      "name": "False positive",
      "format": "markdown",
      "sections": [
        { "part": "summary", "title": "Summary" },
        { "part": "outcome", "title": "Conclusion" },
        { "part": "tuning", "title": "Why the rule matched, and tuning" },
        { "part": "findings", "title": "Findings" },
        { "part": "assumptions", "title": "Assumptions" },
        { "part": "gaps", "title": "Gaps and skipped checks" },
        { "part": "alert", "title": "Alert details" },
        { "part": "entities", "title": "Entities" },
        { "part": "timeline", "title": "Timeline (UTC)" },
        { "part": "actions", "title": "Actions taken" },
        { "part": "open-actions", "title": "Still open" },
        { "part": "recommendations", "title": "Recommendations" },
        { "part": "notes", "title": "Notes" }
      ]
    },
    {
      "id": "undetermined",
      "name": "Inconclusive",
      "format": "markdown",
      "sections": [
        { "part": "summary", "title": "Summary" },
        { "part": "outcome", "title": "Conclusion" },
        { "part": "missing", "title": "What is missing, and next review" },
        { "part": "findings", "title": "What is known" },
        { "part": "assumptions", "title": "Assumptions" },
        { "part": "gaps", "title": "Gaps and skipped checks" },
        { "part": "entities", "title": "Entities" },
        { "part": "timeline", "title": "Timeline (UTC)" },
        { "part": "actions", "title": "Actions taken" },
        { "part": "open-actions", "title": "Still open" },
        { "part": "recommendations", "title": "Recommendations" },
        { "part": "alert", "title": "Alert details" },
        { "part": "notes", "title": "Notes" }
      ]
    },
    {
      "id": "escalation",
      "name": "Escalation",
      "layer": "escalation",
      "format": "markdown",
      "sections": [
        { "part": "escalation-summary", "title": "Escalation summary" },
        { "part": "escalation-intelligence", "title": "Actionable intelligence" },
        { "text": "The full investigation notes follow." }
      ]
    }
  ]
});
