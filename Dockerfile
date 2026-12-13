# VULNERABLE DOCKERFILE — Accumulates the 3 critical containerization mistakes!
FROM python:3.12

WORKDIR /app

# Installs unnecessary attack & debug tools directly into production image
RUN apt-get update && apt-get install -y \
    curl \
    wget \
    netcat-openbsd \
    vim

COPY requirements.txt .
RUN pip install -r requirements.txt

# Creates a non-root user for running the application
RUN useradd -m appuser

# Copies the entire repository (including .git, infra, tests) without .dockerignore
COPY . .

# Run the application as appuser.
USER appuser
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
