#######################################################################################################
# Requirements for the Dockerfile:
# - Setup a runner user with a specific UID and GID. The user should not be a member of the root group.
# - Install uv always with a specific version (0.7.15)
# - Install toolchains for orignal-repo and for the future migrated-repo. Be sure to wrap sections with comment labels
#   to make it easier to find them in the Dockerfile. The format: `# LABEL: <section-name>-setup-begin` and `# LABEL: <section-name>-setup-end`.
# - Work only in $WORKSPACE directory with the following structure:
#   - original-repo
#   - migrated-repo
# - Tests for original-repo should be run to check if everything is set up correctly
# - Reset context to the root directory and root user after the setup
#######################################################################################################

FROM ubuntu:22.04

# Set some default environment variables
ENV PYTHONHASHSEED=0 \
    PYTHONUNBUFFERED=1 \
    PYTHONIOENCODING=UTF-8 \
    WORKSPACE=/workdir \
    TZ=Etc/UTC \
    DEBIAN_FRONTEND=noninteractive \
    RUNNER_USER=runner \
    RUNNER_UID=1000 \
    RUNNER_GID=1000 \
    RUNNER_HOME=/home/runner

# Create runner user first (before any packages are installed)
# Make sure to use given UID and GID
# Make sure it is not a member of the root group
RUN groupadd -g "${RUNNER_GID}" "${RUNNER_USER}" && \
    useradd -m -u "${RUNNER_UID}" -g "${RUNNER_GID}" "${RUNNER_USER}" && \
    gpasswd -d "${RUNNER_USER}" root || true

# Install dependencies
RUN apt-get update && apt-get install -y \
    build-essential \
    software-properties-common \
    sudo \
    curl \
    wget \
    locales \
    tzdata \
    && rm -rf /var/lib/apt/lists/*

# Configure locale
RUN echo "en_US.UTF-8 UTF-8" > /etc/locale.gen && locale-gen

# Install uv: https://docs.astral.sh/uv/guides/integration/docker/#installing-uv
COPY --from=ghcr.io/astral-sh/uv:0.7.15 /uv /uvx /bin/

# Create workspace directory and set permissions
RUN mkdir -p ${WORKSPACE} && \
    chown -R ${RUNNER_USER}:${RUNNER_USER} ${WORKSPACE} && \
    chmod -R u+rwX,go+rX,go-w ${WORKSPACE}

# Copy project files into the container with correct ownership.
COPY --chown=${RUNNER_USER}:${RUNNER_USER} original-repo ${WORKSPACE}/original-repo
COPY --chown=${RUNNER_USER}:${RUNNER_USER} migrated-repo ${WORKSPACE}/migrated-repo

###### USER CONTEXT: BEGIN ######

RUN apt-get update && apt-get install -y \
    time libc6-dev-i386 clang\
    && rm -rf /var/lib/apt/lists/*

# Set the user and working directory
USER ${RUNNER_USER}
WORKDIR $WORKSPACE
ENV HOME=${RUNNER_HOME}

# LABEL: original-repo-setup-begin
# LABEL: original-repo-setup-end

# LABEL: migrated-repo-setup-begin

RUN curl https://sh.rustup.rs -sSf | sh -s -- -y
ENV PATH="${HOME}/.cargo/bin:${PATH}"
RUN cargo --version && \
    rustup toolchain install stable && \
    rustup default stable

# LABEL: migrated-repo-setup-end

# Run tests to check if everything is set up correctly
RUN cd "${WORKSPACE}/original-repo" && \
    make clean test-all

# Run tests for migrated-repo
RUN cd "${WORKSPACE}/migrated-repo" && \
    cargo test --tests --no-fail-fast

###### USER CONTEXT: END ######

# Reset context
USER root
WORKDIR /

