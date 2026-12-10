# One image, three entrypoints: the orchestrator, the two specialists,
# and the eval runner. They share a dependency set, so building three
# near-identical images would be waste, not isolation.
FROM python:3.11-slim AS base

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# postgresql-client provides psql for the migration and seed scripts.
RUN apt-get update \
 && apt-get install -y --no-install-recommends postgresql-client \
 && rm -rf /var/lib/apt/lists/*

# Dependencies first so a code change does not invalidate the pip layer.
COPY requirements.txt .
RUN pip install -r requirements.txt

COPY . .

# Run as a non-root user. The agent holds database credentials and
# executes approved remediations; root in the container buys nothing
# and costs a containment boundary.
RUN useradd --create-home --uid 10001 agent \
 && chown -R agent:agent /app
USER agent

CMD ["python", "-m", "evals.run"]
