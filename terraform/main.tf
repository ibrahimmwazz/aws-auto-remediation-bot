provider "aws" {
  region = "us-east-1"
}

# 1. Zip the Lambda function
data "archive_file" "lambda_zip" {
  type        = "zip"
  source_dir  = "../lambda"
  output_path = "remediate_sg.zip"
}

# 2. IAM Role for Lambda to modify EC2 Security Groups
resource "aws_iam_role" "lambda_exec_role" {
  name = "auto_remediation_lambda_role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Action = "sts:AssumeRole"
      Effect = "Allow"
      Principal = {
        Service = "lambda.amazonaws.com"
      }
    }]
  })
}

resource "aws_iam_role_policy" "lambda_ec2_policy" {
  name = "lambda_ec2_remediation_policy"
  role = aws_iam_role.lambda_exec_role.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = [
          "ec2:RevokeSecurityGroupIngress",
          "ec2:DescribeSecurityGroups"
        ]
        Resource = "*"
      },
      {
        Effect = "Allow"
        Action = [
          "logs:CreateLogGroup",
          "logs:CreateLogStream",
          "logs:PutLogEvents"
        ]
        Resource = "arn:aws:logs:*:*:*"
      }
    ]
  })
}

# 3. Create the Lambda Function
resource "aws_lambda_function" "remediation_bot" {
  filename         = data.archive_file.lambda_zip.output_path
  function_name    = "devsecops-sg-remediation-bot"
  role             = aws_iam_role.lambda_exec_role.arn
  handler          = "remediate_sg.lambda_handler"
  runtime          = "python3.9"
  source_code_hash = data.archive_file.lambda_zip.output_base64sha256
}

# 4. EventBridge Rule to detect Security Group changes via CloudTrail
resource "aws_cloudwatch_event_rule" "sg_change_rule" {
  name        = "capture-sg-ingress-changes"
  description = "Triggers when AuthorizeSecurityGroupIngress API is called"

  event_pattern = jsonencode({
    source = ["aws.ec2"]
    detail-type = ["AWS API Call via CloudTrail"]
    detail = {
      eventSource = ["ec2.amazonaws.com"]
      eventName   = ["AuthorizeSecurityGroupIngress"]
    }
  })
}

# 5. Connect EventBridge to Lambda
resource "aws_cloudwatch_event_target" "trigger_lambda" {
  rule      = aws_cloudwatch_event_rule.sg_change_rule.name
  target_id = "TriggerAutoRemediation"
  arn       = aws_lambda_function.remediation_bot.arn
}

resource "aws_lambda_permission" "allow_eventbridge" {
  statement_id  = "AllowExecutionFromEventBridge"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.remediation_bot.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.sg_change_rule.arn
}
