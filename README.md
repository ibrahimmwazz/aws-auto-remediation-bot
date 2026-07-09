# Automated Cloud Remediation Bot (CSPM)

This repository demonstrates advanced Cloud Security Posture Management (CSPM). It showcases an event-driven architecture that automatically detects and remediates cloud infrastructure misconfigurations in near real-time, removing the reliance on slow, manual human intervention.

## 🛡️ The Problem (Configuration Drift)
In large cloud environments, developers or rogue administrators might accidentally (or maliciously) change security settings directly via the AWS Console, bypassing Terraform/IaC pipelines. A common and critical mistake is opening SSH (Port 22) to the entire public internet (`0.0.0.0/0`), instantly making the network vulnerable to brute-force attacks.

## 🏗️ The DevSecOps Solution (Event-Driven Remediation)
This project deploys a self-healing security mechanism using **AWS EventBridge**, **AWS Lambda**, and **Terraform**.

### How it works:
1. **Event Trigger**: When any user modifies an AWS Security Group (triggering the `AuthorizeSecurityGroupIngress` API call), AWS CloudTrail records the event.
2. **Event Routing**: AWS EventBridge intercepts this specific CloudTrail event instantly.
3. **Lambda Execution**: EventBridge triggers a custom Python AWS Lambda function (`lambda/remediate_sg.py`), passing the event payload.
4. **Logic Evaluation**: The Python script parses the payload to check if the new rule opened Port 22 to `0.0.0.0/0`.
5. **Auto-Remediation**: If the violation is detected, the Lambda function uses `boto3` to instantly execute the `RevokeSecurityGroupIngress` API call, deleting the dangerous rule before an attacker can exploit it.

## 📁 Repository Structure
- `lambda/remediate_sg.py`: The Python bot logic that evaluates and remediates the threat.
- `terraform/main.tf`: The Infrastructure-as-Code that provisions the IAM Roles, the Lambda function, and the EventBridge rules to tie the architecture together securely.

## 🚀 How to Deploy
Ensure you have the AWS CLI configured with appropriate permissions.
```bash
cd terraform
terraform init
terraform apply
```

To test the bot, simply go into the AWS Console and manually add a rule allowing SSH from `0.0.0.0/0` to any Security Group. Refresh the page within 3 seconds, and you will see the rule has been automatically deleted by the bot!

## 📝 Author
Demonstration of elite Cloud Security Posture Management (CSPM) and self-healing infrastructure.
