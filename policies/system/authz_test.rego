package system.authz_test

import data.system.authz

test_health_is_served if {
	authz.allow with input as {"method": "GET", "path": ["health"]}
}

test_guard_decision_is_served if {
	authz.allow with input as {"method": "POST", "path": ["v1", "data", "hawkxdr", "guard", "decision"]}
}

test_policies_cannot_be_replaced if {
	not authz.allow with input as {"method": "PUT", "path": ["v1", "policies", "guard"]}
}

test_data_cannot_be_written if {
	not authz.allow with input as {"method": "PUT", "path": ["v1", "data", "hawkxdr"]}
}

test_other_documents_are_not_served if {
	not authz.allow with input as {"method": "POST", "path": ["v1", "data", "system", "authz"]}
}
