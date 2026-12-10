# Auditless policy-gate example for OPA / Rego.
#
# Input:   an Auditless `--format json` report (`--input report.json`).
# Data:    `examples/opa/policy.json` (or your own `{"auditless": {...}}`).
# Result:  `data.auditless.gate.deny` is empty when the policy passes.
#
# Keep the semantics in sync with `scripts/policy_gate.py`.

package auditless.gate

import rego.v1

# An empty categories list means "gate every category".
categories := object.get(data.auditless, "categories", [])

fail_on_warn := object.get(data.auditless, "fail_on_warn", false)

min_index := object.get(data.auditless, "min_index", null)


# Every FAIL finding in a selected category violates the policy.
deny contains message if {
	some check in input.checks
	check.status == "fail"
	category_selected(check.category)
	message := finding("FAIL", check)
}


# WARN findings violate the policy only when fail_on_warn is enabled.
deny contains message if {
	fail_on_warn
	some check in input.checks
	check.status == "warn"
	category_selected(check.category)
	message := finding("WARN", check)
}


# A missing or too-low hardening index violates the policy.
deny contains message if {
	min_index != null
	input.summary.hardening_index < min_index
	message := sprintf(
		"hardening index %v is below %v",
		[input.summary.hardening_index, min_index],
	)
}


category_selected(category) if {
	count(categories) == 0
}


category_selected(category) if {
	some selected in categories
	selected == category
}


finding(level, check) := message if {
	message := sprintf(
		"%s %s [%s] %s",
		[level, check.test_id, check.category, check.item],
	)
}
