FROM python:3.11-slim

LABEL maintainer="RTF Core Team"
LABEL description="RedTeam Framework — Modular Offensive Security Platform"

# System deps
RUN apt-get update && apt-get install -y --no-install-recommends \
    git curl wget ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Python deps
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Framework source
COPY framework/ ./framework/
COPY rtf.py .
COPY config/ ./config/

# Create runtime dirs
RUN mkdir -p data logs tools wordlists payloads labs scripts

# Non-root user
RUN useradd -m -s /bin/bash rtf && chown -R rtf:rtf /app
USER rtf

EXPOSE 8000 5000

ENTRYPOINT ["python", "rtf.py"]
CMD ["api"]
