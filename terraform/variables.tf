variable "aws_region" {
  description = "AWS region for the Cloud Compliance & SOAR Engine"
  type        = string
  default     = "us-east-1"
}

variable "project_name" {
  description = "Base prefix for all compliance and SOAR resources"
  type        = string
  default     = "cloud-compliance-soar"
}
