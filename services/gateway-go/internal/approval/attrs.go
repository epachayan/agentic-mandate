package approval

import "go.opentelemetry.io/otel/attribute"

func attrDecision(d string) attribute.KeyValue { return attribute.String("decision", d) }
