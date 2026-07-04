# 1. Insecure IAM policy allowing Action "*" on Resource "*"
resource "aws_iam_policy" "wildcard_policy" {
  name        = "wildcard-all-policy"
  path        = "/"
  description = "Intentionally insecure wildcard IAM policy"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Action   = ["*"]
        Effect   = "Allow"
        Resource = "*"
      }
    ]
  })
}

# 2. Clean/secure IAM policy scoped to a specific bucket ARN
resource "aws_iam_policy" "scoped_policy" {
  name        = "scoped-s3-policy"
  path        = "/"
  description = "Secure scoped S3 policy"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Action = [
          "s3:GetObject",
          "s3:PutObject"
        ]
        Effect   = "Allow"
        Resource = "arn:aws:s3:::secure-private-encrypted-s3-bucket-demo/*"
      }
    ]
  })
}
