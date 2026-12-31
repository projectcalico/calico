# Copyright (c) 2025 Tigera, Inc. All rights reserved.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

FROM scratch AS source

ARG TARGETARCH

COPY bin/guardian-${TARGETARCH} /usr/bin/guardian

FROM calico/base

ARG GIT_VERSION

LABEL org.opencontainers.image.description="Guardian is a secure tunnel proxy for management cluster connections."
LABEL org.opencontainers.image.authors="maintainers@tigera.io"
LABEL org.opencontainers.image.source="https://github.com/projectcalico/calico"
LABEL org.opencontainers.image.title="Guardian"
LABEL org.opencontainers.image.vendor="Project Calico"
LABEL org.opencontainers.image.version="${GIT_VERSION}"
LABEL org.opencontainers.image.licenses="Apache-2.0"

LABEL description="Guardian is a secure tunnel proxy for management cluster connections."
LABEL maintainer="maintainers@tigera.io"
LABEL name="Guardian"
LABEL release=1
LABEL summary="Guardian is a secure tunnel proxy for management cluster connections."
LABEL vendor="Project Calico"
LABEL version="${GIT_VERSION}"

COPY --from=source / /

USER 10001:10001

ENTRYPOINT ["/usr/bin/guardian"]
