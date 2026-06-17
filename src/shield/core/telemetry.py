from prometheus_client import Counter, Histogram, Gauge, Summary

# Tier Latency
TIER1_LATENCY = Histogram('shield_tier1_latency_seconds', 'Latency of Tier 1 synchronous dispatcher')
TIER2_LATENCY = Histogram('shield_tier2_latency_seconds', 'Latency of Tier 2 async detonation/enrichment worker')

# Queues & Resources
DETONATION_QUEUE_DEPTH = Gauge('shield_detonation_queue_depth', 'Current depth of async url queue')
REDIS_HEALTH = Gauge('shield_redis_health', 'Redis connection status (1 up, 0 down)')

# Models & Sensors
SENSOR_AVAILABILITY = Gauge('shield_sensor_availability_rate', 'Engine sensor availability', ['engine'])
VERDICT_DISTRIBUTION = Counter('shield_verdict_distribution', 'Total emails classified', ['classification'])

# New Operational Phase 1 Metrics
FEATURE_COVERAGE_RATE = Gauge('shield_feature_coverage_rate', 'Percentage of features populated', ['feature_group'])
FEATURE_VARIANCE = Histogram('shield_feature_variance', 'Variance tracker for macro features', ['feature_name'])
