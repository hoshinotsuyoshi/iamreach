# Made-up example: same resources as ../plan.json, with roles made by for_each.

variable "account" {
  default = "111122223333"
}

locals {
  secret_arn = "arn:aws:secretsmanager:*:${var.account}:secret:db-password-*"
  # role name => statements of its inline policy
  roles = {
    "app-prod-ci"          = [{ actions = ["codebuild:StartBuild"], resources = ["arn:aws:codebuild:*:${var.account}:project/example-app-build"] }]
    "app-prod-dev"         = [{ actions = ["iam:CreateRole", "iam:PutRolePolicy", "sts:AssumeRole"], resources = ["arn:aws:iam::${var.account}:role/new-*"] }]
    "app-prod-ops"         = [{ actions = ["iam:PutRolePolicy"], resources = ["arn:aws:iam::${var.account}:role/app-prod-ops"] }]
    "app-prod-keys"        = [{ actions = ["iam:CreateAccessKey"], resources = ["arn:aws:iam::${var.account}:user/deploy-bot"] }]
    "app-prod-cfnops"      = [{ actions = ["cloudformation:UpdateStack"], resources = ["arn:aws:cloudformation:*:${var.account}:stack/example-app-stack/*"] }]
    "app-prod-viewer"      = [{ actions = ["ecs:DescribeTaskDefinition", "ecs:ListTaskDefinitions"], resources = ["*"] }]
    "app-prod-policyadmin" = [{ actions = ["iam:CreatePolicyVersion"], resources = ["arn:aws:iam::${var.account}:policy/example-app-shared"] }]
  }
  services = {
    "app-prod-build" = { service = "codebuild.amazonaws.com", actions = ["secretsmanager:GetSecretValue"], resources = [local.secret_arn] }
    "app-prod-cfn"   = { service = "cloudformation.amazonaws.com", actions = ["*"], resources = ["*"] }
  }
}

data "aws_iam_policy_document" "trust_account" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::${var.account}:root"]
    }
  }
}

data "aws_iam_policy_document" "role" {
  for_each = local.roles
  dynamic "statement" {
    for_each = each.value
    content {
      actions   = statement.value.actions
      resources = statement.value.resources
    }
  }
}

resource "aws_iam_role" "people" {
  for_each           = local.roles
  name               = each.key
  assume_role_policy = data.aws_iam_policy_document.trust_account.json
  inline_policy {
    name   = "p"
    policy = data.aws_iam_policy_document.role[each.key].json
  }
}

resource "aws_iam_role" "service" {
  for_each = local.services
  name     = each.key
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = each.value.service }, Action = "sts:AssumeRole" }]
  })
  inline_policy {
    name   = "p"
    policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = each.value.actions, Resource = each.value.resources }] })
  }
}

resource "aws_codebuild_project" "build" {
  name         = "example-app-build"
  service_role = aws_iam_role.service["app-prod-build"].arn
}

resource "aws_iam_user" "deploy_bot" {
  name = "deploy-bot"
}

resource "aws_iam_user_policy" "deploy_bot" {
  name   = "p"
  user   = aws_iam_user.deploy_bot.name
  policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "secretsmanager:GetSecretValue", Resource = local.secret_arn }] })
}

resource "aws_cloudformation_stack" "stack" {
  name         = "example-app-stack"
  iam_role_arn = aws_iam_role.service["app-prod-cfn"].arn
}

resource "aws_ecs_task_definition" "app" {
  family = "example-app"
  container_definitions = jsonencode([{
    name        = "app"
    image       = "example/app:1"
    environment = [{ name = "DB_HOST", value = "db.example.internal" }]
  }])
}

resource "aws_iam_policy" "shared" {
  name   = "example-app-shared"
  policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "logs:PutLogEvents", Resource = "*" }] })
}

resource "aws_iam_role_policy_attachment" "shared" {
  role       = aws_iam_role.people["app-prod-ci"].name
  policy_arn = aws_iam_policy.shared.arn
}

resource "aws_secretsmanager_secret" "db" {
  name = "db-password"
}

resource "aws_organizations_policy" "no_create_role" {
  name    = "deny-create-role"
  content = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Deny", Action = "iam:CreateRole", Resource = "*" }] })
}

resource "aws_organizations_policy_attachment" "root" {
  policy_id = aws_organizations_policy.no_create_role.id
  target_id = "r-ab12"
}
