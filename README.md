$]./upload_data_policy.py -d keylime-tpm2evlog.json -s "keylime/tpm2evlog"

$]./upload_data_policy.py -p keylime-mbpolicy.rego -s "keylime/mbpolicy"

$]./check_rule.py -s "keylime/mbpolicy" -r allow -i input.json
