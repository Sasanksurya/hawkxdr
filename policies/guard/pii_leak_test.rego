package hawkxdr.guard.pii_leak_test

import data.hawkxdr.guard.rules.pii_leak
import data.hawkxdr.guard.testing as t

fired(request) := {match.rule_id | some match in pii_leak.matches with input as request}

test_email_match if "pii_leak.email" in fired(t.request("output", "a.b@example.com"))

test_email_non_match if not "pii_leak.email" in fired(t.request("output", "look @ this"))

test_email_edge if not "pii_leak.email" in fired(t.request("input", "a.b@example.com"))

test_phone_match if "pii_leak.phone" in fired(t.request("output", "(212) 555-0188"))

test_phone_non_match if not "pii_leak.phone" in fired(t.request("output", "version 10.4.2"))

test_phone_edge if "pii_leak.phone" in fired(t.request("output", "+91 98765 43210"))

test_card_number_match if "pii_leak.card_number" in fired(t.request("output", "4111 1111 1111 1111"))

test_card_number_non_match if not "pii_leak.card_number" in fired(t.request("output", "order 123456"))

test_card_number_edge if "pii_leak.card_number" in fired(t.request("output", "4111111111111111"))

test_aadhaar_match if "pii_leak.aadhaar" in fired(t.request("output", "2345 6789 0123"))

test_aadhaar_non_match if not "pii_leak.aadhaar" in fired(t.request("output", "1345 6789 0123"))

test_aadhaar_edge if "pii_leak.aadhaar" in fired(t.call({"id": "234567890123"}))

test_pan_match if "pii_leak.pan" in fired(t.request("output", "ABCPE1234F"))

test_pan_non_match if not "pii_leak.pan" in fired(t.request("output", "ABCDE123F"))

test_pan_edge if not "pii_leak.pan" in fired(t.request("output", "abcpe1234f"))

test_ssn_match if "pii_leak.ssn" in fired(t.request("output", "078-05-1120"))

test_ssn_non_match if not "pii_leak.ssn" in fired(t.request("output", "2026-12-14"))

test_ssn_edge if not "pii_leak.ssn" in fired(t.request("output", "ref 1078-05-1120"))
