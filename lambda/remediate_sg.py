import json
import boto3
import logging

logger = logging.getLogger()
logger.setLevel(logging.INFO)

ec2 = boto3.client('ec2')

def lambda_handler(event, context):
    """
    AWS Lambda function triggered by EventBridge (CloudWatch Events).
    Detects if a Security Group was modified to allow inbound SSH (Port 22) from 0.0.0.0/0
    and automatically revokes the rule to maintain compliance.
    """
    logger.info(f"Received event: {json.dumps(event)}")
    
    try:
        # Parse the EventBridge payload for the Security Group modification
        detail = event.get('detail', {})
        event_name = detail.get('eventName')
        
        if event_name not in ['AuthorizeSecurityGroupIngress']:
            logger.info("Not an ingress authorization event. Ignoring.")
            return
            
        request_parameters = detail.get('requestParameters', {})
        group_id = request_parameters.get('groupId')
        ip_permissions = request_parameters.get('ipPermissions', {}).get('items', [])
        
        for permission in ip_permissions:
            from_port = permission.get('fromPort')
            to_port = permission.get('toPort')
            ip_ranges = permission.get('ipRanges', {}).get('items', [])
            
            # Check if Port 22 is open to the public internet
            if from_port == 22 and to_port == 22:
                for ip_range in ip_ranges:
                    if ip_range.get('cidrIp') == '0.0.0.0/0':
                        logger.warning(f"CRITICAL: Security Group {group_id} just opened SSH to 0.0.0.0/0!")
                        
                        # Initiate Automated Remediation
                        logger.info(f"Remediating... Revoking inbound SSH rule for {group_id}")
                        ec2.revoke_security_group_ingress(
                            GroupId=group_id,
                            IpPermissions=[{
                                'IpProtocol': 'tcp',
                                'FromPort': 22,
                                'ToPort': 22,
                                'IpRanges': [{'CidrIp': '0.0.0.0/0'}]
                            }]
                        )
                        logger.info("Remediation successful. Threat neutralized.")
                        return {
                            'statusCode': 200,
                            'body': f'Successfully remediated Security Group {group_id}'
                        }
                        
        logger.info("No compliance violations detected.")
        return {'statusCode': 200, 'body': 'No violations found'}
        
    except Exception as e:
        logger.error(f"Error during remediation: {str(e)}")
        return {'statusCode': 500, 'body': 'Internal server error'}
