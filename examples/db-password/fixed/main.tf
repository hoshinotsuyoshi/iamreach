# Made-up example (see ../README.md). Account, names and values are not real.

locals {
  account    = "111122223333"
  region     = "ap-northeast-1"
  secret_arn = "arn:aws:secretsmanager:${local.region}:${local.account}:secret:app-db-password-*"
}

# --- The role for developers: read-only, and IAM is denied ---------------------

resource "aws_iam_role" "dev_readonly" {
  name = "dev-readonly"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { AWS = "arn:aws:iam::${local.account}:root" }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_role_policy" "dev_readonly" {
  name = "read-only"
  role = aws_iam_role.dev_readonly.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "SeeBuilds"
        Effect   = "Allow"
        Action   = ["codebuild:BatchGetBuilds", "codebuild:BatchGetProjects", "codebuild:ListBuildsForProject"] # fixed: no codebuild:StartBuild
        Resource = "arn:aws:codebuild:${local.region}:${local.account}:project/*"
      },
      {
        Sid      = "SeeFunctions"
        Effect   = "Allow"
        Action   = ["lambda:GetFunctionConfiguration", "lambda:ListFunctions"]
        Resource = "*"
      },
      {
        Sid      = "SeeLogs"
        Effect   = "Allow"
        Action   = ["logs:Describe*", "logs:Get*", "logs:FilterLogEvents"]
        Resource = "*"
      },
      {
        Sid      = "SeeWhichSecretsExist"
        Effect   = "Allow"
        Action   = ["secretsmanager:ListSecrets", "secretsmanager:DescribeSecret"]
        Resource = "*"
      },
      {
        Sid      = "NoIAM"
        Effect   = "Deny"
        Action   = "iam:*"
        Resource = "*"
      },
    ]
  })
}

# --- The database password -------------------------------------------------------

resource "aws_secretsmanager_secret" "db" {
  name = "app-db-password"
}

# --- CodeBuild: a project that runs database migrations ----------------------------

resource "aws_iam_role" "app_migrate" {
  name = "app-migrate"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "codebuild.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
  inline_policy {
    name = "read-db-password"
    policy = jsonencode({
      Version   = "2012-10-17"
      Statement = [{ Effect = "Allow", Action = "secretsmanager:GetSecretValue", Resource = local.secret_arn }]
    })
  }
}

resource "aws_codebuild_project" "app_migrate" {
  name         = "app-migrate"
  service_role = aws_iam_role.app_migrate.arn
}

# --- Lambda: the API, which reads the password from Secrets Manager -----------

resource "aws_iam_role" "app_api" {
  name = "app-api"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "lambda.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
  # fixed: the function's own role reads the secret at run time
  inline_policy {
    name = "read-db-password"
    policy = jsonencode({
      Version   = "2012-10-17"
      Statement = [{ Effect = "Allow", Action = "secretsmanager:GetSecretValue", Resource = local.secret_arn }]
    })
  }
}

resource "aws_lambda_function" "app_api" {
  function_name = "app-api"
  role          = aws_iam_role.app_api.arn
  runtime       = "python3.13"
  handler       = "app.handler"
  filename      = "app.zip"
  # fixed: no environment variables; the code calls GetSecretValue on app-db-password
}
