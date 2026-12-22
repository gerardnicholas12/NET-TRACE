from datetime import datetime, timedelta, timezone


def collect_instance(instance_id, region):
    import boto3
    from botocore.config import Config

    cfg = Config(connect_timeout=5, read_timeout=10, retries={"max_attempts": 2})
    result = {
        "source": "AWS read-only",
        "instance_id": instance_id,
        "region": region,
        "instance_status": "unknown",
        "system_status": "unknown",
    }
    try:
        client = boto3.client("ec2", region_name=region, config=cfg)
        statuses = client.describe_instance_status(InstanceIds=[instance_id], IncludeAllInstances=True)[
            "InstanceStatuses"
        ]
        if statuses:
            s = statuses[0]
            result.update(
                state=s["InstanceState"]["Name"],
                instance_status=s["InstanceStatus"]["Status"],
                system_status=s["SystemStatus"]["Status"],
            )
    except Exception as error:
        result["status_error"] = type(error).__name__
    try:
        cw = boto3.client("cloudwatch", region_name=region, config=cfg)
        now = datetime.now(timezone.utc)
        values = cw.get_metric_statistics(
            Namespace="AWS/EC2",
            MetricName="CPUUtilization",
            Dimensions=[{"Name": "InstanceId", "Value": instance_id}],
            StartTime=now - timedelta(minutes=15),
            EndTime=now,
            Period=300,
            Statistics=["Average"],
        )["Datapoints"]
        if values:
            result["cpu_pct"] = max(values, key=lambda d: d["Timestamp"])["Average"]
    except Exception as error:
        result["metrics_error"] = type(error).__name__
    return result
