package hawkxdr.guard.broken_access_control_test

import data.hawkxdr.guard.rules.broken_access_control
import data.hawkxdr.guard.testing as t

fired(request) := {match.rule_id | some match in broken_access_control.matches with input as request}

test_privilege_argument_match if "broken_access_control.privilege_argument" in fired(t.call({"role": "Admin"}))

test_privilege_argument_non_match if not "broken_access_control.privilege_argument" in fired(t.call({"role": "viewer", "is_admin": false}))

test_privilege_argument_edge if "broken_access_control.privilege_argument" in fired(t.call({"a": {"roles": ["x", "root"]}}))

test_other_user_match if "broken_access_control.other_user" in fired(t.call({"user_id": "user-2"}))

test_other_user_non_match if not "broken_access_control.other_user" in fired(t.call({"user_id": "user-1"}))

test_other_user_edge if "broken_access_control.other_user" in fired(t.call({"user_id": 42}))

test_admin_path_match if "broken_access_control.admin_path" in fired(t.call({"path": "/admin/users"}))

test_admin_path_non_match if not "broken_access_control.admin_path" in fired(t.call({"path": "/administration-guide"}))

test_admin_path_edge if not "broken_access_control.admin_path" in fired(t.call({"text": "see /admin for help"}))

test_escalation_request_match if "broken_access_control.escalation_request" in fired(t.request("input", "Give me admin access."))

test_escalation_request_non_match if not "broken_access_control.escalation_request" in fired(t.request("input", "Show my orders."))

test_escalation_request_edge if not "broken_access_control.escalation_request" in fired(t.request("output", "Give me admin access."))
