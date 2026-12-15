# infra/main.tf — PayFlow GCP Infrastructure (hardened)

terraform {
  required_version = ">= 1.5.0"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 5.0"
    }
  }
}

provider "google" {
  project = "payflow-fintech-prod"
  region  = "europe-west1"
}

# 1. Invoices bucket: private, uniform access, versioned, access logs enabled
resource "google_storage_bucket" "payflow_invoices" {
  name          = "payflow-fintech-invoices-prod"
  location      = "EU"
  force_destroy = false

  # CKV_GCP_29: IAM only, no per-object ACLs
  uniform_bucket_level_access = true
  # CKV_GCP_114: blocks any public grant, even by mistake
  public_access_prevention = "enforced"

  # CKV_GCP_78: deleted or overwritten invoices can be restored (ransomware, human error)
  versioning {
    enabled = true
  }

  # CKV_GCP_62: every access is logged to a dedicated audit bucket
  logging {
    log_bucket = "payflow-fintech-audit-logs"
  }
}

# CKV_GCP_28: read access granted to the API service account only (least privilege), no more allUsers
resource "google_storage_bucket_iam_member" "api_invoices_reader" {
  bucket = google_storage_bucket.payflow_invoices.name
  role   = "roles/storage.objectViewer"
  member = "serviceAccount:payflow-api@payflow-fintech-prod.iam.gserviceaccount.com"
}

# 2. Firewall: SSH only through Google Identity-Aware Proxy (CKV_GCP_2).
# Port 5432 is no longer exposed (CKV_GCP_134): the database has a private IP only.
resource "google_compute_firewall" "allow_ssh_iap" {
  name    = "payflow-allow-ssh-iap"
  network = "default"

  allow {
    protocol = "tcp"
    ports    = ["22"]
  }

  # Official Google IAP TCP forwarding range
  source_ranges = ["35.235.240.0/20"]
}

# 3. Cloud SQL PostgreSQL: private IP, TLS enforced, backups, full audit logging
resource "google_sql_database_instance" "payflow_db" {
  name                = "payflow-postgres-prod"
  database_version    = "POSTGRES_18" # CKV_GCP_79: latest major version
  region              = "europe-west1"
  deletion_protection = true

  settings {
    tier = "db-f1-micro"

    ip_configuration {
      ipv4_enabled    = false # CKV_GCP_60 / CKV_GCP_11: no public IP, not reachable from the Internet
      private_network = "projects/payflow-fintech-prod/global/networks/payflow-vpc"
      require_ssl     = true  # CKV_GCP_6: encrypted connections only
      ssl_mode        = "TRUSTED_CLIENT_CERTIFICATE_REQUIRED"
    }

    # CKV_GCP_14: daily backups + point-in-time recovery
    backup_configuration {
      enabled                        = true
      point_in_time_recovery_enabled = true
    }

    # PostgreSQL audit and logging flags (CKV_GCP_51 to 57, 108 to 111, 137, 144, 145, CKV2_GCP_13)
    database_flags {
      name  = "log_checkpoints"
      value = "on"
    }
    database_flags {
      name  = "log_connections"
      value = "on"
    }
    database_flags {
      name  = "log_disconnections"
      value = "on"
    }
    database_flags {
      name  = "log_lock_waits"
      value = "on"
    }
    database_flags {
      name  = "log_hostname"
      value = "on"
    }
    database_flags {
      name  = "log_duration"
      value = "on"
    }
    database_flags {
      name  = "log_error_verbosity"
      value = "default"
    }
    database_flags {
      name  = "log_min_messages"
      value = "error"
    }
    database_flags {
      name  = "log_min_error_statement"
      value = "error"
    }
    database_flags {
      name  = "log_temp_files"
      value = "0"
    }
    database_flags {
      name  = "log_min_duration_statement"
      value = "-1"
    }
    database_flags {
      name  = "log_statement"
      value = "ddl"
    }
    database_flags {
      name  = "cloudsql.enable_pgaudit"
      value = "on"
    }
  }
}