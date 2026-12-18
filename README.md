# iamreach

If one AWS principal is taken over, what can the attacker reach from it?
iamreach answers this from a Terraform plan, for every principal in turn.

- A **principal** is something in AWS that has permissions: an IAM user, an IAM role, or an
  IAM Identity Center **permission set** (taken as its `AWSReservedSSO_` role in the account).
- A **move** is one action of the attacker: the API calls that are needed together for one goal
  (for example `iam:PassRole` + `lambda:CreateFunction` to run code as another role).
- **Protected** things are the secrets, Lambda environment variables, S3 buckets and
  administrator-equivalent principals that you list in a settings file, with the principals that
  may reach them.
- An **SCP** (service control policy) is an AWS Organizations policy that limits every principal
  of the accounts under the root or OU (organizational unit) it is attached to.

When something protected is reachable, iamreach prints the steps in plain AWS terms.
When nothing is, it writes the **closed set** (every principal and piece of data the attacker can
get) as a Lean file, and the Lean kernel checks that no move leads out of it
(`decide +kernel`; no `native_decide`). It then lists the **assumptions** the result relies on,
each marked `doc` (checked in the AWS documentation, with the URL), `conservative` (not checked,
but set on the attacker's side) or `unverified`.

This is an early skeleton: 5 moves, IAM users / roles / policies, Lambda functions and Secrets
Manager secrets.

## Example: a read-only role that reaches the database password

A made-up account. The full story, with the Terraform and every output, is in
[examples/db-password](examples/db-password/README.md).

![(1) Looks safe? The policy of dev-readonly has no way to the secret. (2) If dev-readonly is taken over, iamreach finds two ways to the password: lambda:GetFunctionConfiguration on app-api shows DB_PASSWORD, and codebuild:StartBuild with buildspecOverride on app-migrate runs commands as role app-migrate, which calls secretsmanager:GetSecretValue on app-db-password. (3) After the fix: StartBuild is removed, app-api has no environment variables, and Lean checks the closed sets.](examples/db-password/diagram.svg)

Icons: [AWS Architecture Icons](https://aws.amazon.com/architecture/icons/), release 2026-07-31, embedded unchanged. The AWS icons are AWS's and are not covered by this repository's Apache-2.0 license.

1. **Looks safe?** Developers use the role `dev-readonly`. Its policy has no
   `secretsmanager:GetSecretValue`, and `iam:*` is denied, so it cannot read a secret or pass a
   role. It can look at builds, functions, logs and the list of secrets. Safe, right?
2. **But what if it is taken over?** Suppose a developer's credentials leak. iamreach asks what
   the attacker can reach from `dev-readonly`. **REACHABLE** means the attacker can get the item:
   the item is compromised.

   ```
   REACHABLE from role dev-readonly:
     environment variables of function app-api
       1. As role dev-readonly, call lambda:GetFunctionConfiguration on function app-api and read its environment variables.
     secret app-db-password
       1. As role dev-readonly, call codebuild:StartBuild on project app-migrate with buildspecOverride. The overriding commands run as role app-migrate.
       2. As role app-migrate, call secretsmanager:GetSecretValue on secret app-db-password and read its value.
   ```

   Neither way calls IAM, so the `iam:*` Deny does not stop them.
3. **After the fix** (`codebuild:StartBuild` removed from `dev-readonly`, and the function reads
   the password from Secrets Manager instead of an environment variable), nothing protected is
   reachable from any role, and Lean checks the closed sets.

## Use

```sh
terraform show -json plan.out > plan.json   # plan JSON only; state files hold secrets
exe/iamreach plan.json --config iamreach.yml
exe/iamreach path/to/terraform/dir --config iamreach.yml   # or read the .tf files directly
```

Reading `.tf` files needs no terraform command. iamreach evaluates the HCL itself: resources,
`data "aws_iam_policy_document"`, `locals`, variable defaults, modules with a local path,
`count` / `for_each`, `dynamic` blocks, templates and common functions. Give root module
variables with `--var name=value` or `--var-file file.tfvars`. Values it cannot know
(attributes Terraform computes, variables without a default, other functions) are read on the
attacker's side, as unknown values in a plan are; an unknown part of a policy string reads as
`*` in an Allow, and leaves a Deny statement out. ARNs that follow from names (roles, users,
policies, buckets, functions, secrets up to the random suffix) are computed. Not read: `.tf.json`,
`.tfvars`, modules from registries or git.

```yaml
# iamreach.yml
account_id: "111122223333"
region: ap-northeast-1
protect:
  - secret: db-password
    allowed: [app-prod-task]
  - lambda_env: app-prod-api
    allowed: [app-prod-task]
  - s3_bucket: example-app-data
    allowed: [app-prod-task]
  - ecs_task_env: example-app   # environment variables of an ECS task definition
    allowed: []
admin:
  allowed: [app-prod-admin]   # may be administrator-equivalent, and so reach everything
organization:                 # optional, for SCPs
  path: [r-ab12, ou-ab12-11111111]   # the root and OUs above this account
  management_account: false          # SCPs do not apply to the management account
external:                     # optional: outside starts (federated identities)
  - name: app-main-ci         # can be named in protect / allowed
    github: example-org/example-app
    sub: repo:example-org/example-app:ref:refs/heads/main   # a trailing "*": any value under it
```

Each outside start is searched like a principal: what can a GitHub workflow with that `sub`
reach if its code is taken over? It assumes roles with `sts:AssumeRoleWithWebIdentity` when
their trust policy's conditions (`sub`, `aud`, ...) allow it. Federated trusts that no declared
start meets are searched too, as "any identity the condition allows". GitHub rulesets and branch
protection are not read: who can push to the ref is listed as an assumption.

`--lang ja` prints the report in Japanese.

`--denies` also classifies each Deny statement by taking it out and searching again: needed
now; needed if Allows widen (every Allow's resources read as `*`); needed if the unverified
assumptions fail; in a move but not effective alone; in no move (outside the model). This is
done by the Ruby search only, not checked in Lean.

### AWS managed policies

```sh
exe/iamreach fetch-managed                      # a common set (ReadOnlyAccess, PowerUserAccess, ...)
exe/iamreach fetch-managed ViewOnlyAccess       # or the page names you need
```

This copies each policy's default version from the
[AWS Managed Policy Reference](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/)
into `$XDG_CACHE_HOME/iamreach/managed-policies` (or `~/.cache/...`; change it with
`--managed-dir` or `IAMREACH_MANAGED_DIR`), one request every 0.5 s. What you fetch is AWS's
content, and its use is subject to AWS's terms.

`IAMREACH_LEAN_JOBS=4` runs 4 Lean processes at once (faster; each takes about 5 GB of memory for
200 principals).

Exit status: 0 nothing reachable, 1 something reachable, 3 a Lean check failed.

Example output (`test/fixtures/reach`):

```
REACHABLE from role app-prod-readonly:
  secret db-password
    1. As role app-prod-readonly, call lambda:UpdateFunctionCode on function app-prod-api to replace its code. The new code runs as role app-prod-task and sees its environment variables.
    2. As role app-prod-task, call secretsmanager:GetSecretValue on secret db-password and read its value.
```

A worked example with the fix and its Lean-checked result: [examples/db-password](examples/db-password/README.md) (a read-only role reaches the database password through CodeBuild and Lambda).

## What is read, and how

- Resources, in the root module and child modules:
  - IAM: `aws_iam_role` (trust policy, `inline_policy`, `managed_policy_arns`,
    `permissions_boundary`), `aws_iam_user`, `aws_iam_role_policy`, `aws_iam_user_policy`,
    `aws_iam_policy`, `aws_iam_role_policy_attachment`, `aws_iam_user_policy_attachment`; groups (`aws_iam_group`, `_group_policy`, `_group_policy_attachment`,
    `_group_membership`, `aws_iam_user_group_membership`), whose policies go to the member users
  - Identity Center: `aws_ssoadmin_permission_set` and its `_inline_policy`,
    `_managed_policy_attachment`, `_customer_managed_policy_attachment`,
    `_permissions_boundary_attachment`, and `aws_ssoadmin_account_assignment`
  - Organizations: `aws_organizations_policy` (SCPs) and `aws_organizations_policy_attachment`
  - `aws_lambda_function`, `aws_secretsmanager_secret`, `aws_kms_key` (key policy), `aws_s3_bucket`,
    `aws_s3_bucket_policy`, `aws_s3_bucket_server_side_encryption_configuration`
- Conditions: String / Arn / Bool / Null / Date operators (with IfExists) on the keys iamreach
  knows (caller ARN and account, tags of the caller and the resource, iam:PassedToService,
  aws:CurrentTime and aws:TokenIssueTime taken as the time of the check) are evaluated, in Lean
  too. Keys the attacker chooses (region, request tags, TLS) are met in an Allow and avoided in a
  Deny; other keys are read the same way and listed. Claims of federated identities
  (for example `token.actions.githubusercontent.com:sub`) are evaluated for outside starts.
- Evaluation within the account: an explicit Deny anywhere wins; every SCP level and the
  permissions boundary must allow; then the principal's own policies, or a resource policy that
  names it (S3), or for trust and key policies the resource policy itself.
- Values unknown at plan time are warned about and read on the attacker's side
  (an unknown policy allows everything; an unknown role is an administrator).
- AWS managed policies: none are bundled. Those you fetched (below) are read, and the
  assumption list gives their version, the day retrieved and the URL. The others are not read;
  each such attachment is listed as an unverified assumption.
- `NotAction`, `NotResource`, `Condition`: an Allow is read as if it always matched, a Deny is left
  out. Each case is listed as an assumption.
  - `aws_codebuild_project`, `aws_cloudformation_stack`, `aws_ecs_task_definition`
- Moves (31):
  - become another principal: `sts:AssumeRole`; `sts:AssumeRoleWithWebIdentity` (outside starts); `iam:PassRole` + `lambda:CreateFunction`,
    `cloudformation:CreateStack`, `codebuild:CreateProject` (+ `StartBuild`) or
    `ec2:RunInstances`; `lambda:UpdateFunctionCode`; `codebuild:StartBuild` with
    `buildspecOverride`; `codebuild:UpdateProject`; `cloudformation:UpdateStack` without
    `RoleARN`; `iam:CreateAccessKey`; `iam:CreateLoginProfile`; `iam:UpdateLoginProfile`;
    `iam:UpdateAssumeRolePolicy` + `sts:AssumeRole`; `iam:CreateRole` + `iam:PutRolePolicy` +
    `sts:AssumeRole`; `iam:AddUserToGroup`
  - write policies (`iam:PutRolePolicy`, `iam:AttachRolePolicy`, `iam:PutUserPolicy`,
    `iam:AttachUserPolicy`, `iam:PutGroupPolicy`, `iam:AttachGroupPolicy`,
    `iam:CreatePolicyVersion`, `iam:SetDefaultPolicyVersion`), then use them as that principal
  - read: `lambda:GetFunctionConfiguration`, `lambda:GetFunction`, `lambda:ListFunctions`,
    `ecs:DescribeTaskDefinition`, `secretsmanager:GetSecretValue` (+ `kms:Decrypt`),
    `s3:GetObject` (+ `kms:Decrypt`)
- The API calls each move needs are checked against the Service Authorization Reference; where
  it lists more (for example `iam:PassRole` for `codebuild:StartBuild`), leaving it out is listed
  as an assumption.

## TODO

Being honest about what is not read

- [x] Resource types iamreach does not read (SSM, Glue, EC2 instances, ...) are listed with counts
  as assumptions (AWS types, and other providers' types on a line of their own).

Coverage

- [ ] More services as moves: SageMaker, Glue, SSM `SendCommand`, Data Pipeline, EC2 Instance Connect.
- [ ] More condition operators: `ForAnyValue:` / `ForAllValues:`, `...IgnoreCase`, `Numeric...`,
  `IpAddress` (now read as "unknown").
- [ ] Resource control policies (RCPs) and session policies.

Scope

- [ ] Paths across accounts (now one account).
- [x] Search from outside starting points: if a GitHub repository's workflow that a role trusts
  through OIDC is taken over, what can it reach? (`external:` in the settings.)

Speed

- [x] The search works on numbers: strings, statements and requests are numbered once, and each principal's possible moves are worked out once (about 0.6 seconds for 100 principals, without YJIT; was about 2.5 seconds).
- [x] `--denies` searches again only what taking a Deny statement out can change (about 3.5 seconds for 100 principals; was about 40 minutes).
- [ ] The Lean check takes about 135 seconds for 100 principals (`rake bench`; 45 seconds with `IAMREACH_LEAN_JOBS=4`).

Use

- [ ] Try on real-world Terraform beyond the test fixtures.
- [ ] Publish the gem, set up CI, and add usage examples to this README.

## Related tools

- [iamprover](https://github.com/UTKARSH698/iamprover): proves from a Terraform plan, with the Z3 SMT solver, that a principal cannot be reached through role-assumption chains or roles passed to services, with SCPs, RCPs, boundaries and bucket policies. The closest tool (it also checks taking over existing compute as single steps). iamreach checks its result in Lean, chains the takeover of existing resources (CodeBuild, CloudFormation, Lambda) and reads that return secrets (such as Lambda environment variables) as steps of a path, and lists the assumptions behind a "cannot reach" result.
- [PMapper](https://github.com/nccgroup/PMapper): reads a live account through the AWS APIs and searches multi-step paths over a graph of principals (last commit 2022-02-03). iamreach reads Terraform instead of an account.
- [Prowler](https://github.com/prowler-cloud/prowler), [Cloudsplaining](https://github.com/salesforce/cloudsplaining), [Checkov](https://github.com/bridgecrewio/checkov): find known risky combinations of permissions in one policy or principal (Checkov on Terraform, through Cloudsplaining; Prowler also has Attack Paths for live accounts). iamreach chains steps across principals.
- [IAM Access Analyzer](https://docs.aws.amazon.com/IAM/latest/UserGuide/access-analyzer-custom-policy-checks.html): an AWS service; its custom policy checks look at one policy at a time (from Terraform with [tf-policy-validator](https://github.com/aws-actions/terraform-aws-iam-policy-validator)).
- [pathfinding.cloud](https://github.com/DataDog/pathfinding.cloud): a catalog of privilege-escalation paths, each with the permissions it needs; a guide when adding moves.
- [iam-vulnerable](https://github.com/BishopFox/iam-vulnerable): Terraform that creates deliberately vulnerable IAM paths; used to try iamreach.

## Layout

- `lib/` Ruby: reads the plan, searches, writes the Lean facts, prints the report.
- `lean/` Lean 4 (core only): policy evaluation, moves with sources, and the theorem
  `sound : closedOK M start cp cd = true → ¬ Unsafe M start`.
- `scripts/check-axioms.sh` checks that the theorems use only `propext`, `Quot.sound` and
  `Classical.choice`.

## Develop

Ruby 4.0 and Lean 4.36 (`elan`). `rake` runs the tests, `lake build` and the axioms check.
`rake bench` times the Lean check and `--denies` on a made-up account (`rake 'bench[100,600,60]'` or `BENCH_PRINCIPALS` / `BENCH_MAX_SECONDS` / `BENCH_DENIES_MAX_SECONDS`: principals and the time limits in seconds; not part of `rake`).

## License

Apache-2.0
