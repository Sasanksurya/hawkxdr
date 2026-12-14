package hawkxdr.guard.leaked_secret_test

import data.hawkxdr.guard.rules.leaked_secret
import data.hawkxdr.guard.testing as t

fired(request) := {match.rule_id | some match in leaked_secret.matches with input as request}

test_provider_key_match if "leaked_secret.provider_key" in fired(t.request("input", concat("", ["AKIA", "QZ3N7YB2K5WDP4XM"])))

test_provider_key_non_match if not "leaked_secret.provider_key" in fired(t.request("input", "AKIA is a key prefix"))

test_provider_key_edge if "leaked_secret.provider_key" in fired(t.call({"k": concat("", ["AKIA", "QZ3N7YB2K5WDP4XM"])}))

test_private_key_match if "leaked_secret.private_key" in fired(t.request("output", concat("", ["-----BEGIN ", "PRIVATE KEY-----"])))

test_private_key_non_match if not "leaked_secret.private_key" in fired(t.request("output", "-----BEGIN PUBLIC KEY-----"))

test_private_key_edge if "leaked_secret.private_key" in fired(t.request("input", concat("", ["-----BEGIN PGP ", "PRIVATE KEY BLOCK-----"])))

test_connection_string_match if "leaked_secret.connection_string" in fired(t.request("input", concat("", ["postgresql://u:", "s3cret@db/app"])))

test_connection_string_non_match if not "leaked_secret.connection_string" in fired(t.request("input", "postgresql://db:5432/app"))

test_connection_string_edge if not "leaked_secret.connection_string" in fired(t.request("input", "postgresql://u:<password>@db/app"))

test_jwt_match if "leaked_secret.jwt" in fired(t.request("output", concat("", ["eyJhbGciOiJIUzI1NiJ9.", "eyJzdWIiOiIxIn0.abcdefghijkl"])))

test_jwt_non_match if not "leaked_secret.jwt" in fired(t.request("output", "eyJ is how they start"))

test_jwt_edge if "leaked_secret.jwt" in fired(t.request("input", concat("", ["eyJhbGciOiJIUzI1NiJ9.", "eyJzdWIiOiIxIn0.abcdefghijkl"])))

test_bearer_token_match if "leaked_secret.bearer_token" in fired(t.request("output", concat("", ["Bearer ", "abc123abc123abc123abc123"])))

test_bearer_token_non_match if not "leaked_secret.bearer_token" in fired(t.request("output", "Bearer authentication-is-described-here"))

test_bearer_token_edge if "leaked_secret.bearer_token" in fired(t.request("input", concat("", ["bearer ", "ABC123ABC123ABC123ABC123"])))
