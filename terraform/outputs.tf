output "governed_sg_id" {
  description = "Governed Security Group ID protected by automated SOAR remediation"
  value       = aws_security_group.governed_sg.id
}

output "governed_bucket_name" {
  description = "Governed S3 bucket name protected against public exposure drift"
  value       = aws_s3_bucket.governed_app_bucket.id
}

output "compliance_ledger_table" {
  description = "DynamoDB Compliance Ledger table recording drift remediation and MTTR"
  value       = aws_dynamodb_table.compliance_ledger.name
}

output "remediator_function_name" {
  description = "AWS Lambda SOAR auto-remediation function name"
  value       = aws_lambda_function.remediator.function_name
}

output "cloudtrail_name" {
  description = "Multi-region KMS-encrypted CloudTrail trail name"
  value       = aws_cloudtrail.governance_trail.name
}

output "soar_dlq_url" {
  description = "KMS-encrypted SQS Dead-Letter Queue URL for failed async SOAR invocations"
  value       = aws_sqs_queue.soar_dlq.url
}
