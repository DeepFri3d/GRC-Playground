FROM ubuntu:24.04

USER root

RUN apt-get update && apt-get install -y gnupg software-properties-common curl jq python3 python3-yaml

# Install Conftest (bundles OPA 1.x, so policies use Rego v1 syntax)
ARG CONFTEST_VERSION=0.69.0
ARG CONFTEST_SHA256=96fc2fbf11f0afde51256647127e6f00a64ce839a4d9a0a1aef2426c0e6f4b3f
RUN cd /tmp && \
    curl -sSfL -o conftest.tar.gz https://github.com/open-policy-agent/conftest/releases/download/v${CONFTEST_VERSION}/conftest_${CONFTEST_VERSION}_Linux_x86_64.tar.gz && \
    echo "${CONFTEST_SHA256}  conftest.tar.gz" | sha256sum --check && \
    tar -xzf conftest.tar.gz conftest && \
    mv conftest /usr/local/bin/conftest && \
    chmod +x /usr/local/bin/conftest && \
    rm conftest.tar.gz

# Install Terraform
RUN curl -fsSL https://apt.releases.hashicorp.com/gpg | gpg --dearmor -o /usr/share/keyrings/hashicorp-archive-keyring.gpg && \
    echo "deb [signed-by=/usr/share/keyrings/hashicorp-archive-keyring.gpg] https://apt.releases.hashicorp.com $(lsb_release -cs) main" | \
    tee /etc/apt/sources.list.d/hashicorp.list && \
    apt-get update && apt-get install -y terraform

USER ubuntu
