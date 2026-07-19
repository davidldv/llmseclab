# Infrastructure — offense/defense (Terraform + Checkov)

`infra/vulnerable/` and `infra/secure/` describe the **same** ECS-on-EC2
deployment of the two APIs and differ ONLY in security policy. Nothing is ever
`terraform apply`-ed — the roots are proven by static analysis.

Reproduce:
```bash
terraform -chdir=infra/vulnerable init -backend=false && terraform -chdir=infra/vulnerable validate
checkov -d infra/vulnerable   # expect failures
checkov -d infra/secure       # expect clean
diff -r infra/vulnerable infra/secure   # see the security delta
```

## The seven deltas

| # | Vulnerable | Secure | Checkov ID(s) | Lesson |
|---|---|---|---|---|
| 1 | instance role `Action:"*" Resource:"*"` | scoped to secret + log ARNs | CKV_AWS_63, CKV_AWS_355, CKV_AWS_62, CKV2_AWS_40, CKV_AWS_286, CKV_AWS_287, CKV_AWS_288, CKV_AWS_289, CKV_AWS_290 | least privilege; the role SSRF→IMDS steals |
| 2 | SG `0.0.0.0/0` all ports | ALB-only ingress | CKV_AWS_260, CKV_AWS_24, CKV_AWS_25, CKV_AWS_277, CKV_AWS_382, CKV_AWS_23 | network exposure |
| 3 | IMDSv1 (`http_tokens="optional"`) | IMDSv2 (`"required"`) | CKV_AWS_79 | ties to the SSRF→IMDS attack (scenario 6) |
| 4 | secrets as plaintext env | Secrets Manager `secrets` | (no Checkov policy ID fired — see note below) | secret handling |
| 5 | ECR scan off, mutable tags | scan_on_push, immutable | CKV_AWS_163, CKV_AWS_51, CKV_AWS_136 | supply-chain / image hygiene |
| 6 | log group unencrypted, no retention | KMS + retention | CKV_AWS_158, CKV_AWS_66, CKV_AWS_338 | audit/log protection |
| 7 | ALB plain HTTP | HTTPS listener | CKV_AWS_2, CKV_AWS_103, CKV_AWS_378, CKV2_AWS_20, CKV_AWS_131, CKV_AWS_91, CKV_AWS_150, CKV2_AWS_28, CKV_AWS_261 | transport security |

`checkov -d infra/vulnerable` reports **35 failed / 20 passed** checks
(Checkov 3.3.8, terraform framework). Row 4 has no dedicated Checkov
*policy* ID in this install: Checkov's IaC rule set doesn't ship an
"ECS task-definition plaintext env secret" policy check (that class of
finding is normally caught by Checkov's separate secrets-scanning
framework via entropy/regex heuristics on the literal string, which the
placeholder values here — deliberately not real-looking high-entropy
secrets — don't trip). The misconfiguration is still real and still
reviewer-visible in `compute.tf`; the secure root removes it by moving
both values into `aws_secretsmanager_secret` + task-definition `secrets`
references instead of `environment`.

Secure-side confirmation (`checkov -d infra/secure` clean run) is filled in
by Task 6.
