# METADATA
# title: IAM policy grants every action on every resource
# description: An Allow statement with Action "*" and Resource "*" gives full admin rights.
# scope: package
# schemas:
#   - input: schema["cloud"]
# custom:
#   id: GATE-0001
#   long_id: gate-aws-iam-admin-wildcard
#   provider: aws
#   service: iam
#   severity: CRITICAL
#   recommended_action: List the exact actions and resources the policy needs.
#   input:
#     selector:
#       - type: cloud
#         subtypes:
#           - service: iam
#             provider: aws
package user.gate.aws.iam.gate0001

import rego.v1

as_list(x) := x if is_array(x)

as_list(x) := [x] if not is_array(x)

grants_all(document) if {
	value := json.unmarshal(document)
	some statement in as_list(value.Statement)
	lower(statement.Effect) == "allow"
	"*" in as_list(statement.Action)
	"*" in as_list(statement.Resource)
}

policies contains policy if {
	some policy in input.aws.iam.policies
}

policies contains policy if {
	some kind in ["roles", "users", "groups"]
	some owner in input.aws.iam[kind]
	some policy in owner.policies
}

deny contains res if {
	some policy in policies
	grants_all(policy.document.value)
	res := result.new("IAM policy allows every action (\"*\") on every resource (\"*\").", policy.document)
}
