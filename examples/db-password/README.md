# A read-only role that reaches the database password

A made-up account (all names and values are examples).

![(1) Looks safe? The policy of dev-readonly has no way to the secret. (2) If dev-readonly is taken over, iamreach finds two ways to the password: lambda:GetFunctionConfiguration on app-api shows DB_PASSWORD, and codebuild:StartBuild with buildspecOverride on app-migrate runs commands as role app-migrate, which calls secretsmanager:GetSecretValue on app-db-password. (3) After the fix: StartBuild is removed, app-api has no environment variables, and Lean checks the closed sets.](diagram.svg)

Icons: [AWS Architecture Icons](https://aws.amazon.com/architecture/icons/), release 2026-07-31, embedded unchanged. The AWS icons are AWS's and are not covered by this repository's Apache-2.0 license.

- [`vulnerable/main.tf`](vulnerable/main.tf): the account as it is
- [`fixed/main.tf`](fixed/main.tf): the same account with two changes
- [`iamreach.yml`](iamreach.yml): what to protect, and who may reach it

## 1. Looks safe?

Developers use the role `dev-readonly` day to day. Here is its policy (in `vulnerable/main.tf`):

| Statement | Effect | Actions |
| --- | --- | --- |
| `SeeBuildsAndRerunThem` | Allow | `codebuild:BatchGetBuilds`, `BatchGetProjects`, `ListBuildsForProject`, `StartBuild` |
| `SeeFunctions` | Allow | `lambda:GetFunctionConfiguration`, `lambda:ListFunctions` |
| `SeeLogs` | Allow | `logs:Describe*`, `logs:Get*`, `logs:FilterLogEvents` |
| `SeeWhichSecretsExist` | Allow | `secretsmanager:ListSecrets`, `secretsmanager:DescribeSecret` |
| `NoIAM` | Deny | `iam:*` |

There is no `secretsmanager:GetSecretValue`, so it cannot read a secret. `iam:*` is denied, so it
cannot pass or create roles. It can look at builds, functions, logs and the list of secrets, and
that is all. Safe, right?

Also in the account:

- The secret `app-db-password` holds the database password.
- The CodeBuild project `app-migrate` runs database migrations. Its service role `app-migrate`
  may call `secretsmanager:GetSecretValue` on `app-db-password`.
- The Lambda function `app-api` gets the password in the environment variable `DB_PASSWORD`.

`iamreach.yml` says that only `app-migrate` and `app-api` may reach the secret, and nobody may
read the function's environment variables.

## 2. But what if it is taken over?

Suppose an attacker takes over `dev-readonly`, for example because a developer's credentials
leak. iamreach asks what the attacker can reach from there. In its report, **REACHABLE** means
the attacker can get the item: the item is compromised. Here the database password is reachable,
in two ways.

## 3. The two ways iamreach finds

```sh
exe/iamreach examples/db-password/vulnerable --config examples/db-password/iamreach.yml --out /tmp/iamreach-example
```

```
REACHABLE from role dev-readonly:
  environment variables of function app-api
    1. As role dev-readonly, call lambda:GetFunctionConfiguration on function app-api and read its environment variables.
  secret app-db-password
    1. As role dev-readonly, call codebuild:StartBuild on project app-migrate with buildspecOverride. The overriding commands run as role app-migrate.
    2. As role app-migrate, call secretsmanager:GetSecretValue on secret app-db-password and read its value.

not reachable from role app-migrate
  closed set: principals [role app-migrate]; data [secret app-db-password]
  Lean: checked (axioms: propext, Classical.choice, Quot.sound)

not reachable from role app-api
  closed set: principals [role app-api]; data []
  Lean: checked (axioms: propext, Classical.choice, Quot.sound)

Assumptions:
  ...
    - startBuild: what it yields — the build runs the overriding buildspec with the project's service role; iam:PassRole (listed in the SAR API table for StartBuild) is taken as not needed when the role is not changed
  ...

Lean: 2 closed sets checked, 3.17 s (/tmp/iamreach-example)
```

(The list of assumptions has 85 lines; one of them is kept here. Exit status 1.)

### The steps, one by one

Through CodeBuild:

1. Sign in as `dev-readonly`.
2. Call `codebuild:StartBuild` on the project `app-migrate`, with `buildspecOverride` set to a
   buildspec whose command is `aws secretsmanager get-secret-value --secret-id app-db-password`.
3. CodeBuild runs that command with the project's service role `app-migrate`, which may read the
   secret. The value is printed in the build log.
4. Read the build log (`dev-readonly` may call `logs:GetLogEvents`). The command could as well
   send the value anywhere else.

Through Lambda:

1. Sign in as `dev-readonly`.
2. Call `lambda:GetFunctionConfiguration` on the function `app-api`. The response has
   `Environment.Variables`, and `DB_PASSWORD` is in it.

### Why this is easy to miss

- The policy never names `secretsmanager:GetSecretValue`. The password is read by the role of
  the build, not by `dev-readonly`, and in the Lambda case it is not read from Secrets Manager
  at all.
- `StartBuild` looks like "run the job again". With `buildspecOverride` the caller chooses the
  commands, and they run with the project's role.
- Denying `iam:*` feels like it stops passing roles. `StartBuild` does not change the role, so
  `iam:PassRole` is not needed (iamreach lists this as an assumption on the attacker's side).
- `GetFunctionConfiguration` looks like reading settings. The settings include the environment
  variables.

`--denies` shows that the Deny everyone relies on does not stand between `dev-readonly` and the
password:

```sh
exe/iamreach examples/db-password/vulnerable --config examples/db-password/iamreach.yml --no-lean --denies
```

```
Deny statements (each taken out in turn and searched again; not checked in Lean):
  in a move, but not effective alone:
    - aws_iam_role_policy.dev_readonly statement NoIAM (role dev-readonly): iam:* on *
```

Taking `NoIAM` out changes nothing that is reachable, even with every Allow widened to `*`:
the role has no IAM Allow for it to deny, and neither path calls IAM.

## 4. After the fix

`fixed/main.tf` changes two things:

1. `dev-readonly` loses `codebuild:StartBuild`. Builds are started by the pipeline, not by
   people.
2. `app-api` no longer gets the password in an environment variable. Its role `app-api` may call
   `secretsmanager:GetSecretValue` on `app-db-password`, and the code reads the secret when it
   runs.

```sh
exe/iamreach examples/db-password/fixed --config examples/db-password/iamreach.yml --out /tmp/iamreach-example
```

```
not reachable from role dev-readonly
  closed set: principals [role dev-readonly]; data []
  Lean: checked (axioms: propext, Classical.choice, Quot.sound)

not reachable from role app-migrate
  closed set: principals [role app-migrate]; data [secret app-db-password]
  Lean: checked (axioms: propext, Classical.choice, Quot.sound)

not reachable from role app-api
  closed set: principals [role app-api]; data [secret app-db-password]
  Lean: checked (axioms: propext, Classical.choice, Quot.sound)

Assumptions:
  ...

Warnings (values not known at plan time, read on the attacker's side):
  - function app-api has no environment variables; nothing to protect

Lean: 3 closed sets checked, 1.37 s (/tmp/iamreach-example)
```

(Exit status 0.) The closed set of `dev-readonly` holds no principal but itself and no data:
everything it can get is its own permissions. The Lean kernel checked, for each of the three
roles, that no move leads out of its closed set. The warning says that the `lambda_env` entry
in `iamreach.yml` now has nothing to protect.

`--lang ja` prints the same report in Japanese.
