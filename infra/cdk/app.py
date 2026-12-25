#!/usr/bin/env python3
"""CDK app entry point for envault infrastructure."""

import aws_cdk as cdk
from cdk_nag import AwsSolutionsChecks
from stacks.envault_stack import EnvaultStack

app = cdk.App()
# cdk-nag 3 runs as a policy-validation plugin and fails synth on any finding.
# The acknowledged rules are also written to template Metadata for audit.
cdk.Validations.of(app).add_plugins(
    AwsSolutionsChecks(app, write_suppressions_to_cloud_formation=True)
)
EnvaultStack(
    app,
    "EnvaultStack",
    description="envault — KMS envelope encryption state management infrastructure",
)
app.synth()
