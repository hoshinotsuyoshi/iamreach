# Made-up example: a read-only role that can replace the code of a function whose role
# reads a secret. Same resources as ../plan.json.

data "aws_caller_identity" "current" {}

locals {
  account = data.aws_caller_identity.current.account_id
  prefix  = "app-prod"
}

data "aws_iam_policy_document" "trust_account" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::${local.account}:root"]
    }
  }
}

resource "aws_iam_role" "readonly" {
  name               = "${local.prefix}-readonly"
  assume_role_policy = data.aws_iam_policy_document.trust_account.json
}

resource "aws_iam_role_policy" "readonly" {
  name = "read"
  role = aws_iam_role.readonly.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "Lambda"
        Effect   = "Allow"
        Action   = ["lambda:List*", "lambda:UpdateFunctionCode"]
        Resource = "arn:aws:lambda:ap-northeast-1:${local.account}:function:${local.prefix}-*"
      },
      {
        Sid      = "Describe"
        Effect   = "Allow"
        Action   = "secretsmanager:DescribeSecret"
        Resource = "*"
      },
    ]
  })
}

resource "aws_iam_role" "admin" {
  name               = "${local.prefix}-admin"
  assume_role_policy = data.aws_iam_policy_document.trust_account.json
}

resource "aws_iam_role_policy_attachment" "admin" {
  role       = aws_iam_role.admin.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}

resource "aws_secretsmanager_secret" "db" {
  name = "db-password"
}

module "api" {
  source     = "./modules/api"
  prefix     = local.prefix
  secret_arn = aws_secretsmanager_secret.db.arn
}
