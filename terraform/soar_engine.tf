data "archive_file" "remediator_zip" {
  type        = "zip"
  source_dir  = "${path.module}/../cloud/remediator"
  output_path = "${path.module}/../build/remediator.zip"
}

resource "aws_cloudwatch_log_group" "remediator_logs" {
  name              = "/aws/lambda/${local.name_prefix}-remediator"
  retention_in_days = 7
}

# Encrypted Dead-Letter Queue for failed async SOAR invocations (prevents silent drift loss)
resource "aws_sqs_queue" "soar_dlq" {
  name                      = "${local.name_prefix}-soar-dlq"
  message_retention_seconds = 1209600 # 14 days
  kms_master_key_id         = aws_kms_key.compliance_key.arn
}

data "aws_iam_policy_document" "lambda_assume_role" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "remediator_role" {
  name               = "${local.name_prefix}-remediator-role"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume_role.json
}

# Strictly scoped least-privilege IAM policy: ZERO resource wildcards ("*")
data "aws_iam_policy_document" "remediator_policy" {
  statement {
    sid       = "RevokeIngressOnGovernedSecurityGroupOnly"
    effect    = "Allow"
    actions   = ["ec2:RevokeSecurityGroupIngress"]
    resources = [aws_security_group.governed_sg.arn]
  }

  statement {
    sid       = "RestorePublicAccessBlockOnGovernedBucketOnly"
    effect    = "Allow"
    actions   = ["s3:PutBucketPublicAccessBlock"]
    resources = [aws_s3_bucket.governed_app_bucket.arn]
  }

  statement {
    sid       = "WriteComplianceLedgerOnly"
    effect    = "Allow"
    actions   = ["dynamodb:PutItem"]
    resources = [aws_dynamodb_table.compliance_ledger.arn]
  }

  statement {
    sid       = "SendFailedEventsToSOARDLQOnly"
    effect    = "Allow"
    actions   = ["sqs:SendMessage"]
    resources = [aws_sqs_queue.soar_dlq.arn]
  }

  statement {
    sid    = "UseComplianceCMKForLedgerAndDLQOnly"
    effect = "Allow"
    actions = [
      "kms:Decrypt",
      "kms:GenerateDataKey",
      "kms:DescribeKey"
    ]
    resources = [aws_kms_key.compliance_key.arn]
  }

  statement {
    sid    = "WriteOwnCloudWatchLogsOnly"
    effect = "Allow"
    actions = [
      "logs:CreateLogStream",
      "logs:PutLogEvents"
    ]
    resources = ["${aws_cloudwatch_log_group.remediator_logs.arn}:*"]
  }
}

resource "aws_iam_role_policy" "remediator_least_privilege" {
  name   = "soar-remediator-least-privilege"
  role   = aws_iam_role.remediator_role.id
  policy = data.aws_iam_policy_document.remediator_policy.json
}

resource "aws_lambda_function" "remediator" {
  function_name    = "${local.name_prefix}-remediator"
  role             = aws_iam_role.remediator_role.arn
  handler          = "handler.lambda_handler"
  runtime          = "python3.12"
  architectures    = ["x86_64"]
  filename         = data.archive_file.remediator_zip.output_path
  source_code_hash = data.archive_file.remediator_zip.output_base64sha256
  timeout          = 15
  memory_size      = 256

  dead_letter_config {
    target_arn = aws_sqs_queue.soar_dlq.arn
  }

  environment {
    variables = {
      GOVERNED_SG_ID          = aws_security_group.governed_sg.id
      GOVERNED_BUCKET_NAME    = aws_s3_bucket.governed_app_bucket.id
      COMPLIANCE_LEDGER_TABLE = aws_dynamodb_table.compliance_ledger.name
      SOAR_ROLE_NAME          = aws_iam_role.remediator_role.name
    }
  }

  depends_on = [
    aws_cloudwatch_log_group.remediator_logs,
    aws_iam_role_policy.remediator_least_privilege
  ]
}

# --- EVENTBRIDGE RULE 1: Detect Security Group Ingress Drift (CIS 5.2 / 5.3) ---

resource "aws_cloudwatch_event_rule" "sg_ingress_drift" {
  name        = "${local.name_prefix}-sg-drift"
  description = "Detects AuthorizeSecurityGroupIngress changes on the governed Security Group"

  event_pattern = jsonencode({
    source      = ["aws.ec2"]
    detail-type = ["AWS API Call via CloudTrail"]
    detail = {
      eventSource = ["ec2.amazonaws.com"]
      eventName   = ["AuthorizeSecurityGroupIngress"]
      requestParameters = {
        groupId = [aws_security_group.governed_sg.id]
      }
      userIdentity = {
        arn = [
          {
            "anything-but" = {
              prefix = "arn:aws:sts::${local.account_id}:assumed-role/${aws_iam_role.remediator_role.name}/"
            }
          }
        ]
      }
    }
  })
}

resource "aws_cloudwatch_event_target" "sg_drift_to_lambda" {
  rule      = aws_cloudwatch_event_rule.sg_ingress_drift.name
  target_id = "soar-remediator-sg"
  arn       = aws_lambda_function.remediator.arn
}

resource "aws_lambda_permission" "allow_eventbridge_sg" {
  statement_id  = "AllowExecutionFromEventBridgeSGDrift"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.remediator.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.sg_ingress_drift.arn
}

# --- EVENTBRIDGE RULE 2: Detect ModifySecurityGroupRules Bypass (CIS 5.2 / 5.3) ---
# Does not filter nested requestParameters in EventBridge because CloudTrail casings vary;
# Lambda enforces strict GOVERNED_SG_ID scoping before taking any action.

resource "aws_cloudwatch_event_rule" "sg_modify_drift" {
  name        = "${local.name_prefix}-sg-modify-drift"
  description = "Detects ModifySecurityGroupRules bypass attempts (e.g., private rule widened to 0.0.0.0/0)"

  event_pattern = jsonencode({
    source      = ["aws.ec2"]
    detail-type = ["AWS API Call via CloudTrail"]
    detail = {
      eventSource = ["ec2.amazonaws.com"]
      eventName   = ["ModifySecurityGroupRules"]
      userIdentity = {
        arn = [
          {
            "anything-but" = {
              prefix = "arn:aws:sts::${local.account_id}:assumed-role/${aws_iam_role.remediator_role.name}/"
            }
          }
        ]
      }
    }
  })
}

resource "aws_cloudwatch_event_target" "sg_modify_drift_to_lambda" {
  rule      = aws_cloudwatch_event_rule.sg_modify_drift.name
  target_id = "soar-remediator-sg-modify"
  arn       = aws_lambda_function.remediator.arn
}

resource "aws_lambda_permission" "allow_eventbridge_sg_modify" {
  statement_id  = "AllowExecutionFromEventBridgeSGModifyDrift"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.remediator.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.sg_modify_drift.arn
}

# --- EVENTBRIDGE RULE 3: Detect S3 Public Access Block Drift (CIS 2.1.4) ---

resource "aws_cloudwatch_event_rule" "s3_public_access_drift" {
  name        = "${local.name_prefix}-s3-drift"
  description = "Detects weakening or deletion of S3 Public Access Block on the governed bucket"

  event_pattern = jsonencode({
    source      = ["aws.s3"]
    detail-type = ["AWS API Call via CloudTrail"]
    detail = {
      eventSource = ["s3.amazonaws.com"]
      eventName = [
        "PutBucketPublicAccessBlock",
        "DeleteBucketPublicAccessBlock"
      ]
      requestParameters = {
        bucketName = [aws_s3_bucket.governed_app_bucket.id]
      }
      userIdentity = {
        arn = [
          {
            "anything-but" = {
              prefix = "arn:aws:sts::${local.account_id}:assumed-role/${aws_iam_role.remediator_role.name}/"
            }
          }
        ]
      }
    }
  })
}

resource "aws_cloudwatch_event_target" "s3_drift_to_lambda" {
  rule      = aws_cloudwatch_event_rule.s3_public_access_drift.name
  target_id = "soar-remediator-s3"
  arn       = aws_lambda_function.remediator.arn
}

resource "aws_lambda_permission" "allow_eventbridge_s3" {
  statement_id  = "AllowExecutionFromEventBridgeS3Drift"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.remediator.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.s3_public_access_drift.arn
}
