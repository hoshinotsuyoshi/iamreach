# Made-up example: same resources as ../plan.json (permission set, SCP, bucket and key
# policies).

locals {
  account = "111122223333"
  # roles that may use the data key
  key_users = ["app-prod-task", "app-prod-reader"]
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

resource "aws_iam_role" "task" {
  name = "app-prod-task"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "lambda.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
  inline_policy {
    name = "read"
    policy = jsonencode({
      Version   = "2012-10-17"
      Statement = [{ Effect = "Allow", Action = ["secretsmanager:GetSecretValue", "s3:GetObject", "kms:Decrypt"], Resource = "*" }]
    })
  }
}

resource "aws_lambda_function" "api" {
  function_name = "app-prod-api"
  role          = aws_iam_role.task.arn
  environment {
    variables = { LOG_LEVEL = "info" }
  }
}

resource "aws_iam_role" "reader" {
  name               = "app-prod-reader"
  assume_role_policy = data.aws_iam_policy_document.trust_account.json
}

resource "aws_iam_role" "auditor" {
  name               = "app-prod-auditor"
  assume_role_policy = data.aws_iam_policy_document.trust_account.json
  inline_policy {
    name = "read"
    policy = jsonencode({
      Version   = "2012-10-17"
      Statement = [{ Effect = "Allow", Action = ["s3:GetObject", "s3:ListBucket", "kms:Decrypt"], Resource = "*" }]
    })
  }
}

resource "aws_secretsmanager_secret" "db" {
  name = "db-password"
}

resource "aws_s3_bucket" "data" {
  bucket = "example-app-data"
}

data "aws_iam_policy_document" "bucket" {
  statement {
    sid       = "ReaderRole"
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.data.arn}/*"]
    principals {
      type        = "AWS"
      identifiers = [aws_iam_role.reader.arn]
    }
  }
  statement {
    sid       = "TlsOnly"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.data.arn, "${aws_s3_bucket.data.arn}/*"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "data" {
  bucket = aws_s3_bucket.data.id
  policy = data.aws_iam_policy_document.bucket.json
}

data "aws_iam_policy_document" "key" {
  statement {
    sid       = "Admin"
    actions   = ["kms:*"]
    resources = ["*"]
    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::${local.account}:role/app-prod-admin"]
    }
  }
  statement {
    sid       = "Use"
    actions   = ["kms:Decrypt", "kms:GenerateDataKey"]
    resources = ["*"]
    principals {
      type        = "AWS"
      identifiers = [for r in local.key_users : "arn:aws:iam::${local.account}:role/${r}"]
    }
  }
}

resource "aws_kms_key" "data" {
  description = "example-app-data"
  policy      = data.aws_iam_policy_document.key.json
}

resource "aws_s3_bucket_server_side_encryption_configuration" "data" {
  bucket = aws_s3_bucket.data.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.data.arn
    }
  }
}

resource "aws_iam_policy" "boundary" {
  name = "operator-boundary"
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["lambda:*", "s3:*", "secretsmanager:*", "kms:*", "sts:AssumeRole"], Resource = "*" }]
  })
}

resource "aws_ssoadmin_permission_set" "operator" {
  name         = "ExampleOperator"
  instance_arn = "arn:aws:sso:::instance/ssoins-0000000000000000"
}

resource "aws_ssoadmin_permission_set_inline_policy" "operator" {
  instance_arn       = aws_ssoadmin_permission_set.operator.instance_arn
  permission_set_arn = aws_ssoadmin_permission_set.operator.arn
  inline_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["lambda:UpdateFunctionConfiguration", "secretsmanager:GetSecretValue", "iam:CreateRole"], Resource = "*" }]
  })
}

resource "aws_ssoadmin_managed_policy_attachment" "operator" {
  instance_arn       = aws_ssoadmin_permission_set.operator.instance_arn
  permission_set_arn = aws_ssoadmin_permission_set.operator.arn
  managed_policy_arn = "arn:aws:iam::aws:policy/ExampleReadOnly"
}

resource "aws_ssoadmin_permissions_boundary_attachment" "operator" {
  instance_arn       = aws_ssoadmin_permission_set.operator.instance_arn
  permission_set_arn = aws_ssoadmin_permission_set.operator.arn
  permissions_boundary {
    customer_managed_policy_reference {
      name = aws_iam_policy.boundary.name
      path = "/"
    }
  }
}

resource "aws_ssoadmin_account_assignment" "operator" {
  instance_arn       = aws_ssoadmin_permission_set.operator.instance_arn
  permission_set_arn = aws_ssoadmin_permission_set.operator.arn
  principal_id       = "00000000-0000-0000-0000-000000000000"
  principal_type     = "GROUP"
  target_id          = local.account
  target_type        = "AWS_ACCOUNT"
}

resource "aws_organizations_policy" "no_secret_read" {
  name = "deny-db-secret-read"
  type = "SERVICE_CONTROL_POLICY"
  content = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Sid = "NoDbSecret", Effect = "Deny", Action = "secretsmanager:GetSecretValue", Resource = "arn:aws:secretsmanager:*:${local.account}:secret:db-*" }]
  })
}

resource "aws_organizations_policy_attachment" "root" {
  policy_id = aws_organizations_policy.no_secret_read.id
  target_id = "r-ab12"
}
