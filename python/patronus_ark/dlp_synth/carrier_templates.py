# SPDX-License-Identifier: AGPL-3.0-only
"""Carrier families and rule profiles for ``dlp_synth.carriers`` (E04).

A family is one document shape (a .env file, a Kubernetes Secret, a Go file, a German
support ticket ...) that belongs to exactly one split. Templates use these markers:

* ``<<value>>`` once: the generated value, wrapped by the rule profile and escaped by
  the family (``json``, ``xml`` or ``indent``).
* ``<<KEY>>``, ``<<key>>``, ``<<keyCamel>>``, ``<<KeyPascal>>``, ``<<key-kebab>>``,
  ``<<Key-Header>>``: the profile key name in the carrier's naming style.
* ``<<label>>``: the profile label in the family language.

``env_ref`` replaces the first string (which contains ``<<value>>``) by an environment or
template reference for the ``env_ref`` hard negative. Templates hold no secret values;
the self-scan test keeps it that way.
"""

from __future__ import annotations

import textwrap
from typing import NamedTuple


class Family(NamedTuple):
    id: str
    format: str
    language: str
    split: str
    template: str
    env_ref: tuple[str, str]
    escape: tuple[str, ...] = ()
    indent: int = 0
    multiline: bool = False
    accepts: frozenset[str] = frozenset({"secret", "identifier"})
    content: tuple[str, ...] = ()
    syntax: str | None = None
    code_language: str | None = None


class Profile(NamedTuple):
    entity: str
    group: str
    kind: str
    key: str
    label_en: str
    label_de: str
    # "<<value>>" inside a carrier-independent wrapper, or {generator: wrapper}.
    wrap: str | dict[str, str] | None = None


def _t(text: str) -> str:
    return textwrap.dedent(text.removeprefix("\n"))


INFRA = frozenset({"secret"})
CONFIG = frozenset({"secret", "identifier"})
PROSE = frozenset({"secret", "identifier", "fragment"})
# G-PROSE: a value handed over after its noun in a chat, ticket or mail.
HANDOVER = PROSE | {"handover"}
CODE = ("content.source_code",)
LOG = ("content.system_log",)
DUMP = ("content.database_dump", "content.sql")
METRIC = ("content.business_metric",)


def _code(id, language, split, code_language, template, env_ref, escape=("json",), multiline=True):
    return Family(
        id, "code", language, split, _t(template), env_ref, escape, 0, multiline, CONFIG, CODE, None, code_language
    )


def _prose(id, format, language, split, template, env_ref, content=()):
    return Family(id, format, language, split, _t(template), env_ref, (), 0, True, HANDOVER, content)


def _dump(id, language, split, template, env_ref):
    return Family(id, "sql", language, split, _t(template), env_ref, ("json",), 0, True, CONFIG, DUMP)


FAMILIES = (
    # ── dev ──────────────────────────────────────────────────────────────────
    Family(
        "env.app_dotenv", "env", "de", "dev",
        _t("""
            # .env – lokale Entwicklung (nicht einchecken)
            APP_ENV=development
            APP_PORT=8080
            LOG_LEVEL=debug
            <<KEY>>=<<value>>
            REDIS_URL=redis://localhost:6379/0
            """),
        ("<<value>>", "${VAULT_<<KEY>>}"),
    ),
    Family(
        "yaml.app_config", "yaml", "en", "dev",
        _t("""
            # config/production.yaml
            server:
              host: 0.0.0.0
              port: 8443
              request_timeout: 30s
            integrations:
              upstream:
                enabled: true
                base_url: https://api.example.com/v2
                <<key>>: "<<value>>"
            """),
        ('"<<value>>"', '"${<<KEY>>}"'),
        ("json",), 0, True, CONFIG, (), "yaml",
    ),
    Family(
        "json.service_config", "json", "en", "dev",
        _t("""
            {
              "service": "invoice-export",
              "region": "eu-central-1",
              "retries": 3,
              "credentials": {
                "<<key>>": "<<value>>"
              },
              "trace_id": "3f2b8c1e-9a4d-4e7b-b1c2-5d6e7f8a9b0c"
            }
            """),
        ('"<<value>>"', '"${<<KEY>>}"'),
        ("json",), 0, True, CONFIG, (), "json",
    ),
    Family(
        "toml.service", "toml", "de", "dev",
        _t("""
            # Konfiguration des Abgleichdienstes
            [server]
            bind = "127.0.0.1:9000"
            worker = 4

            [upstream]
            basis_url = "https://api.example.de/v2"
            <<key>> = "<<value>>"
            """),
        ('"<<value>>"', '"${<<KEY>>}"'),
        ("json",), 0, True, CONFIG, (), "toml",
    ),
    Family(
        "hcl.terraform_provider", "hcl", "en", "dev",
        _t("""
            terraform {
              required_version = ">= 1.6"
            }

            provider "acme" {
              region  = "eu-central-1"
              <<key>> = "<<value>>"
            }

            resource "acme_bucket" "reports" {
              name = "reports-prod"
            }
            """),
        ('"<<value>>"', "var.<<key>>"),
        ("json",), 0, True, INFRA,
    ),
    Family(
        "xml.app_config", "xml", "de", "dev",
        _t("""
            <?xml version="1.0" encoding="utf-8"?>
            <!-- Einstellungen für den Rechnungsexport -->
            <configuration>
              <appSettings>
                <add key="Umgebung" value="Produktion" />
                <add key="<<KeyPascal>>" value="<<value>>" />
              </appSettings>
            </configuration>
            """),
        ('"<<value>>"', '"%<<KEY>>%"'),
        ("xml",), 0, False, CONFIG, (), "xml",
    ),
    Family(
        "properties.spring", "properties", "en", "dev",
        _t("""
            # application.properties
            spring.application.name=order-service
            server.port=8081
            spring.datasource.url=jdbc:postgresql://db:5432/orders
            app.<<key-kebab>>=<<value>>
            management.endpoints.web.exposure.include=health,info
            """),
        ("<<value>>", "${<<KEY>>}"),
        ("json",), 0, True,
    ),
    Family(
        "shell.export_cli", "shell", "de", "dev",
        _t("""
            $ export <<KEY>>='<<value>>'
            $ ./bin/sync --region eu-west-1 --dry-run
            Synchronisiere 214 Objekte … fertig (3,2 s)
            """),
        ("'<<value>>'", '"$(pass show ci/<<key-kebab>>)"'),
        (), 0, True, INFRA,
    ),
    Family(
        "dockerfile.env", "dockerfile", "en", "dev",
        _t("""
            FROM python:3.12-slim
            WORKDIR /app
            COPY requirements.txt .
            RUN pip install --no-cache-dir -r requirements.txt
            ENV <<KEY>>=<<value>>
            COPY . .
            CMD ["gunicorn", "app:create_app()", "--bind", "0.0.0.0:8000"]
            """),
        ("ENV <<KEY>>=<<value>>", "ARG <<KEY>>\nENV <<KEY>>=${<<KEY>>}"),
        (), 0, False, INFRA,
    ),
    Family(
        "ci_yaml.github_actions", "ci_yaml", "de", "dev",
        _t("""
            # Deployment nach Staging bei jedem Push auf main
            name: deploy
            on:
              push:
                branches: [main]
            jobs:
              deploy:
                runs-on: ubuntu-24.04
                env:
                  <<KEY>>: "<<value>>"
                steps:
                  - uses: actions/checkout@v4
                  - run: ./scripts/deploy.sh staging
            """),
        ('"<<value>>"', "${{ secrets.<<KEY>> }}"),
        ("json",), 0, True, INFRA, (), "yaml",
    ),
    Family(
        "jupyter.code_cell", "jupyter", "de", "dev",
        _t(r"""
            {
             "cells": [
              {
               "cell_type": "markdown",
               "metadata": {},
               "source": ["## Datensätze abrufen"]
              },
              {
               "cell_type": "code",
               "execution_count": 1,
               "metadata": {},
               "outputs": [],
               "source": [
                "import requests\n",
                "<<key>> = \"<<value>>\"\n",
                "antwort = requests.get(\"https://api.example.de/v1/datensaetze\", headers={\"X-Api-Key\": <<key>>}, timeout=10)"
               ]
              }
             ],
             "metadata": {"kernelspec": {"display_name": "Python 3", "language": "python", "name": "python3"}},
             "nbformat": 4,
             "nbformat_minor": 5
            }
            """),
        (r"\"<<value>>\"", r"os.environ[\"<<KEY>>\"]"),
        ("json", "json"), 0, True, CONFIG, CODE, "json",
    ),
    Family(
        "log.app_text", "log", "en", "dev",
        _t("""
            2026-09-14T08:12:03.441Z INFO  [main] c.a.billing.App - Starting billing-api v2.8.1 on ip-10-0-3-17 (pid 4121)
            2026-09-14T08:12:03.902Z DEBUG [main] c.a.billing.Config - effective config: region=eu-central-1 <<key>>=<<value>> retries=3
            2026-09-14T08:12:04.117Z INFO  [main] c.a.billing.App - Started billing-api in 0.68 s
            """),
        ("<<value>>", "${<<KEY>>}"),
        (), 0, False, PROSE, LOG,
    ),
    Family(
        "http.request_headers", "http", "en", "dev",
        _t("""
            POST /v1/exports HTTP/1.1
            Host: api.example.com
            User-Agent: export-worker/1.4.2
            Accept: application/json
            Content-Type: application/json
            <<Key-Header>>: <<value>>

            {"format": "csv", "since": "2026-09-01"}
            """),
        ("<<value>>", "{{<<keyCamel>>}}"),
    ),
    Family(
        "env.worker_dotenv", "env", "en", "dev",
        _t("""
            # .env for the report worker (copied from .env.example)
            WORKER_QUEUE=reports
            WORKER_CONCURRENCY=4
            <<KEY>>=<<value>>
            SENTRY_ENVIRONMENT=staging
            """),
        ("<<value>>", "${<<KEY>>:?missing}"),
    ),
    Family(
        "yaml.versand_de", "yaml", "de", "dev",
        _t("""
            # Einstellungen für den Versanddienst
            dienst:
              name: versand
              port: 8090
            anbindungen:
              spedition:
                basis_url: https://api.example.de/v1
                <<keyCamel>>: "<<value>>"
            """),
        ('"<<value>>"', '"${<<KEY>>}"'),
        ("json",), 0, True, CONFIG, (), "yaml",
    ),
    Family(
        "json.lagerabgleich_de", "json", "de", "dev",
        _t("""
            {
              "dienst": "lagerabgleich",
              "umgebung": "produktion",
              "zugang": {
                "<<keyCamel>>": "<<value>>",
                "anmerkung": "nur für den nächtlichen Lauf"
              }
            }
            """),
        ('"<<value>>"', '"${<<KEY>>}"'),
        ("json",), 0, True, CONFIG, (), "json",
    ),
    Family(
        "toml.reconciler", "toml", "en", "dev",
        _t("""
            # reconciler settings
            [server]
            listen = "0.0.0.0:7000"
            threads = 8

            [auth]
            <<key>> = "<<value>>"
            """),
        ('"<<value>>"', '"${<<KEY>>}"'),
        ("json",), 0, True, CONFIG, (), "toml",
    ),
    Family(
        "hcl.objektspeicher_de", "hcl", "de", "dev",
        _t("""
            # Zugang für den Objektspeicher, wird in Q4 auf Vault umgestellt
            provider "objektspeicher" {
              region  = "eu-central-1"
              <<key>> = "<<value>>"
            }

            resource "objektspeicher_bucket" "berichte" {
              name = "berichte-prod"
            }
            """),
        ('"<<value>>"', "var.<<key>>"),
        ("json",), 0, True, INFRA,
    ),
    Family(
        "xml.exporter_attribute", "xml", "en", "dev",
        _t("""
            <?xml version="1.0" encoding="utf-8"?>
            <!-- connection settings for the report exporter -->
            <exporter>
              <endpoint url="https://reports.example.com/api" timeout="30" />
              <credentials <<keyCamel>>="<<value>>" />
            </exporter>
            """),
        ('"<<value>>"', '"${<<KEY>>}"'),
        ("xml",), 0, False, CONFIG, (), "xml",
    ),
    Family(
        "properties.lager_de", "properties", "de", "dev",
        _t("""
            # Anwendungseinstellungen Lagerverwaltung
            spring.application.name=lagerverwaltung
            server.port=8082
            lager.standort=hamburg
            lager.<<key-kebab>>=<<value>>
            """),
        ("<<value>>", "${<<KEY>>}"),
        ("json",), 0, True,
    ),
    Family(
        "shell.curl_header", "shell", "en", "dev",
        _t("""
            $ curl -sS https://api.example.com/v1/status \\
            >   -H "Accept: application/json" \\
            >   -H "<<Key-Header>>: <<value>>"
            {"status":"ok","version":"3.4.0"}
            """),
        ('"<<Key-Header>>: <<value>>"', '"<<Key-Header>>: $<<KEY>>"'),
        (), 0, False, INFRA,
    ),
    Family(
        "dockerfile.runtime_de", "dockerfile", "de", "dev",
        _t("""
            # Laufzeit-Image für den Abgleichdienst
            FROM eclipse-temurin:21-jre
            WORKDIR /opt/abgleich
            COPY target/abgleich.jar app.jar
            ENV <<KEY>>="<<value>>"
            ENTRYPOINT ["java", "-jar", "app.jar"]
            """),
        ('ENV <<KEY>>="<<value>>"', "ARG <<KEY>>\nENV <<KEY>>=${<<KEY>>}"),
        (), 0, False, INFRA,
    ),
    Family(
        "ci_yaml.nightly_export", "ci_yaml", "en", "dev",
        _t("""
            # nightly export job
            name: nightly-export
            on:
              schedule:
                - cron: "0 2 * * *"
            jobs:
              export:
                runs-on: ubuntu-24.04
                steps:
                  - uses: actions/checkout@v4
                  - run: ./scripts/export.sh
                    env:
                      <<KEY>>: "<<value>>"
            """),
        ('"<<value>>"', "${{ secrets.<<KEY>> }}"),
        ("json",), 0, True, INFRA, (), "yaml",
    ),
    Family(
        "jupyter.env_cell", "jupyter", "en", "dev",
        _t(r"""
            {
             "cells": [
              {
               "cell_type": "code",
               "execution_count": 2,
               "metadata": {},
               "outputs": [],
               "source": [
                "import os\n",
                "os.environ[\"<<KEY>>\"] = \"<<value>>\"\n",
                "client = ReportClient.from_env()"
               ]
              }
             ],
             "metadata": {"kernelspec": {"display_name": "Python 3", "language": "python", "name": "python3"}},
             "nbformat": 4,
             "nbformat_minor": 5
            }
            """),
        (r"\"<<value>>\"", r"os.environ.get(\"VAULT_<<KEY>>\", \"\")"),
        ("json", "json"), 0, True, CONFIG, CODE, "json",
    ),
    Family(
        "log.abgleich_text_de", "log", "de", "dev",
        _t("""
            2026-09-14 08:12:03,441 INFO  [main] Abgleich gestartet (Version 2.8.1, Knoten lager-02)
            2026-09-14 08:12:03,902 DEBUG [main] Konfiguration geladen: mandant=0042 <<key>>=<<value>> wiederholungen=3
            2026-09-14 08:12:04,117 INFO  [main] Abgleich bereit nach 0,68 s
            """),
        ("<<value>>", "${<<KEY>>}"),
        (), 0, False, PROSE, LOG,
    ),
    Family(
        "http.lieferungen_de", "http", "de", "dev",
        _t("""
            GET /v1/lieferungen?status=offen HTTP/1.1
            Host: api.example.de
            Accept: application/json
            Accept-Language: de-DE
            <<Key-Header>>: <<value>>
            """),
        ("<<value>>", "{{<<keyCamel>>}}"),
    ),
    _code(
        "code.python.client_de", "de", "dev", "python",
        '''
        """Abruf offener Rechnungen aus dem Buchhaltungssystem."""
        import requests

        <<KEY>> = "<<value>>"


        def offene_rechnungen(kunden_id: str) -> list[dict]:
            antwort = requests.get(
                f"https://api.example.de/v1/kunden/{kunden_id}/rechnungen",
                headers={"X-Api-Key": <<KEY>>},
                timeout=10,
            )
            antwort.raise_for_status()
            return antwort.json()["daten"]
        ''',
        ('"<<value>>"', 'os.environ["<<KEY>>"]'),
    ),
    _code(
        "code.javascript.express", "en", "dev", "javascript",
        """
        const express = require("express");
        const { Client } = require("./client");

        const app = express();
        const client = new Client({
          baseUrl: "https://api.example.com",
          <<keyCamel>>: "<<value>>",
        });

        app.get("/health", (_req, res) => res.json({ ok: true }));
        app.listen(3000);
        """,
        ('"<<value>>"', "process.env.<<KEY>>"),
    ),
    _code(
        "code.typescript.service", "en", "dev", "typescript",
        """
        import { HttpClient } from "@acme/http";

        export const <<keyCamel>>: string = "<<value>>";

        export async function listProjects(http: HttpClient): Promise<string[]> {
          const res = await http.get<{ items: { name: string }[] }>("/v1/projects", {
            headers: { "X-Api-Key": <<keyCamel>> },
          });
          return res.items.map((p) => p.name);
        }
        """,
        ('"<<value>>"', 'process.env.<<KEY>> ?? ""'),
    ),
    _code(
        "code.go.client", "en", "dev", "go",
        """
        package billing

        import (
        \t"net/http"
        \t"time"
        )

        const <<keyCamel>> = "<<value>>"

        func NewClient() *http.Client {
        \treturn &http.Client{Timeout: 10 * time.Second}
        }
        """,
        ('const <<keyCamel>> = "<<value>>"', 'var <<keyCamel>> = os.Getenv("<<KEY>>")'),
    ),
    _code(
        "code.java.constant_de", "de", "dev", "java",
        """
        package com.acme.zahlungen;

        import java.net.http.HttpClient;
        import java.time.Duration;

        // Zugangsdaten für den Zahlungsdienst, Umstellung auf Vault folgt
        public final class ZahlungsKonfiguration {
            private static final String <<KEY>> = "<<value>>";

            public static HttpClient client() {
                return HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build();
            }
        }
        """,
        ('"<<value>>"', 'System.getenv("<<KEY>>")'),
    ),
    _code(
        "code.csharp.const_de", "de", "dev", "csharp",
        """
        using System.Net.Http;

        namespace Acme.Berichte;

        // Client für den Berichtsdienst
        public static class BerichtsClient
        {
            private const string <<KeyPascal>> = "<<value>>";

            public static HttpClient Erzeugen() => new HttpClient { BaseAddress = new Uri("https://berichte.example.de/") };
        }
        """,
        (
            'private const string <<KeyPascal>> = "<<value>>";',
            'private static readonly string <<KeyPascal>> = Environment.GetEnvironmentVariable("<<KEY>>");',
        ),
    ),
    _code(
        "code.rust.const_de", "de", "dev", "rust",
        """
        use std::time::Duration;

        // Zugang zum Import-Endpunkt
        const <<KEY>>: &str = "<<value>>";

        pub fn client() -> reqwest::Client {
            reqwest::Client::builder()
                .timeout(Duration::from_secs(10))
                .build()
                .expect("HTTP-Client")
        }
        """,
        ('const <<KEY>>: &str = "<<value>>";', 'static <<KEY>>: &str = env!("<<KEY>>");'),
    ),
    _code(
        "code.ruby.uploader", "en", "dev", "ruby",
        """
        require "net/http"

        module Acme
          class Uploader
            API_HOST = "https://uploads.example.com"
            <<KEY>> = "<<value>>"

            def call(path)
              Net::HTTP.get(URI("#{API_HOST}/#{path}"))
            end
          end
        end
        """,
        ('"<<value>>"', 'ENV.fetch("<<KEY>>")'),
    ),
    _prose(
        "chat.en.standup", "chat", "en", "dev",
        """
        [09:41] maria.k: anyone have the <<label>> for the staging box? CI is red 😕
        [09:43] tom.w: here you go: <<value>>
        [09:43] tom.w: please don't paste it anywhere else, I'll rotate it on Friday
        """,
        ("<<value>>", "it's `$<<KEY>>` in the staging env, ask me if it doesn't resolve"),
    ),
    _prose(
        "chat.de.standup", "chat", "de", "dev",
        """
        [08:15] lena.s: Kurze Frage: Wie lautet der Wert für „<<label>>“ in der Testumgebung? 🙏
        [08:17] daniel.r: <<value>>
        [08:17] daniel.r: Aber bitte nur lokal verwenden, wird nächste Woche getauscht.
        """,
        ("<<value>>", "steht als $<<KEY>> in der .env auf dem Jump-Host"),
    ),
    _prose(
        "ticket.en.integration", "ticket", "en", "dev",
        """
        Ticket #48213 — Integration failing after key rotation
        Priority: High | Component: billing-sync | Reporter: ops-oncall

        Steps to reproduce:
        1. Run `billing-sync --once`
        2. Observe 401 from upstream

        Note from reporter: the job still uses the old <<label>>. Current value in the config: <<value>>
        """,
        ("<<value>>", "${<<KEY>>} (resolved from the job environment)"),
    ),
    _prose(
        "ticket.de.schnittstelle", "ticket", "de", "dev",
        """
        Ticket #20931 – Schnittstelle zum Lieferanten liefert 403
        Priorität: hoch · Komponente: edi-gateway · Gemeldet von: Leitstand

        Beschreibung:
        Seit dem Update am 12.09. schlägt der Abruf fehl. Laut Konfiguration hinterlegt (<<label>>): <<value>>
        Bitte prüfen, ob der Wert noch gültig ist.
        """,
        ("<<value>>", "${<<KEY>>} aus der Umgebung des Jobs"),
    ),
    _prose(
        "mail.en.handover", "mail", "en", "dev",
        """
        From: Alex Turner <alex.turner@example.com>
        To: devops@example.com
        Subject: Credentials for the new reporting job
        Date: Mon, 14 Sep 2026 09:12:44 +0200

        Hi team,

        as discussed, here is the <<label>> for the reporting job:

        <<value>>

        It's only needed until the vault integration is live.

        Thanks,
        Alex
        """,
        ("<<value>>", "(stored in the vault as <<key>>; the job reads it from ${<<KEY>>})"),
    ),
    _prose(
        "mail.de.abschluss", "mail", "de", "dev",
        """
        Von: Katrin Müller <k.mueller@example.de>
        An: it-betrieb@example.de
        Betreff: Zugangsdaten Monatsabschluss
        Datum: Mo., 14. Sep. 2026 08:55:10 +0200

        Hallo zusammen,

        anbei wie besprochen die Zugangsdaten für den Abschlusslauf (<<label>>):

        <<value>>

        Bitte nach dem Lauf löschen.

        Viele Grüße
        Katrin
        """,
        ("<<value>>", "(liegt im Vault unter <<key>>, der Lauf liest ${<<KEY>>})"),
    ),
    # ── holdout ──────────────────────────────────────────────────────────────
    Family(
        "env.compose_quoted", "env", "en", "holdout",
        _t("""
            # docker compose environment (staging)
            COMPOSE_PROJECT_NAME=billing
            POSTGRES_HOST=db
            POSTGRES_PORT=5432
            <<KEY>>="<<value>>"
            FEATURE_FLAGS=export,audit
            """),
        ('"<<value>>"', '"${SECRETS_<<KEY>>}"'),
        ("json",), 0, True,
    ),
    Family(
        "yaml.k8s_secret", "yaml", "de", "holdout",
        _t("""
            # Zugangsdaten für den Abrechnungsdienst
            apiVersion: v1
            kind: Secret
            metadata:
              name: abrechnung-zugang
              namespace: payments
              labels:
                app.kubernetes.io/name: abrechnung
            type: Opaque
            stringData:
              <<key-kebab>>: |
                <<value>>
            """),
        ("|\n    <<value>>", '"{{ .Values.secrets.<<keyCamel>> }}"'),
        ("indent",), 4, True, CONFIG, (), "yaml",
    ),
    Family(
        "json.compact_job", "json", "de", "holdout",
        _t("""
            {"name":"monatsabschluss","beschreibung":"Exportjob für Rechnungen","zeitplan":"0 3 1 * *","einstellungen":{"<<keyCamel>>":"<<value>>","probelauf":false}}
            """),
        ('"<<value>>"', '"${<<KEY>>}"'),
        ("json",), 0, True, CONFIG, (), "json",
    ),
    Family(
        "toml.credentials_literal", "toml", "en", "holdout",
        _t("""
            # ~/.config/acme/credentials.toml
            [profile.default]
            region = "eu-west-1"
            output = "json"

            [profile.default.auth]
            <<key>> = '''<<value>>'''
            """),
        ("'''<<value>>'''", '"${<<KEY>>}"'),
        (), 0, True, CONFIG, (), "toml",
    ),
    Family(
        "hcl.nomad_job", "hcl", "de", "holdout",
        _t("""
            job "abrechnung" {
              datacenters = ["fra1"]

              group "api" {
                task "server" {
                  driver = "docker"

                  # Zugangsdaten bis zur Vault-Migration
                  env {
                    <<KEY>> = <<EOT
            <<value>>
            EOT
                  }
                }
              }
            }
            """),
        ("<<EOT\n<<value>>\nEOT", '"${var.<<key>>}"'),
        (), 0, True, INFRA,
    ),
    Family(
        "xml.maven_settings", "xml", "en", "holdout",
        _t("""
            <?xml version="1.0" encoding="UTF-8"?>
            <!-- Maven settings for the build agents -->
            <settings>
              <servers>
                <server>
                  <id>internal-releases</id>
                  <username>ci-deploy</username>
                  <<<keyCamel>>><<value>></<<keyCamel>>>
                </server>
              </servers>
            </settings>
            """),
        ("<<value>>", "${env.<<KEY>>}"),
        ("xml",), 0, True, CONFIG, (), "xml",
    ),
    Family(
        "properties.ini", "properties", "de", "holdout",
        _t("""
            ; Konfiguration Exportdienst
            [allgemein]
            mandant = 0042
            log_level = INFO

            [api]
            endpunkt = https://api.example.de/v1
            <<key>> = <<value>>
            """),
        ("<<value>>", "%(ENV_<<KEY>>)s"),
    ),
    Family(
        "shell.cli_flag", "shell", "en", "holdout",
        _t("""
            #!/usr/bin/env bash
            # deploy script, run from the repository root
            set -euo pipefail
            ./deploy.sh --env prod --<<key-kebab>> "<<value>>" --timeout 120
            """),
        ('"<<value>>"', '"$<<KEY>>"'),
        (), 0, False, INFRA,
    ),
    Family(
        "dockerfile.build_arg", "dockerfile", "de", "holdout",
        _t("""
            # Build-Image für die Rechnungs-API
            FROM node:20-alpine AS build
            WORKDIR /src
            ARG <<KEY>>="<<value>>"
            RUN npm ci && npm run build
            FROM nginx:1.27-alpine
            COPY --from=build /src/dist /usr/share/nginx/html
            """),
        ('ARG <<KEY>>="<<value>>"', "ARG <<KEY>>"),
        (), 0, False, INFRA,
    ),
    Family(
        "ci_yaml.gitlab", "ci_yaml", "en", "holdout",
        _t("""
            # pipeline for staging deployments
            stages: [test, deploy]
            variables:
              <<KEY>>: "<<value>>"
              DEPLOY_ENV: staging
            deploy:
              stage: deploy
              image: alpine:3.20
              script:
                - ./deploy.sh "$DEPLOY_ENV"
            """),
        ('"<<value>>"', '"${VAULT_<<KEY>>}"'),
        ("json",), 0, True, INFRA, (), "yaml",
    ),
    Family(
        "jupyter.stream_output", "jupyter", "en", "holdout",
        _t(r"""
            {
             "cells": [
              {
               "cell_type": "code",
               "execution_count": 3,
               "metadata": {},
               "outputs": [
                {"name": "stdout", "output_type": "stream", "text": ["config loaded\n", "<<key>>=<<value>>\n"]}
               ],
               "source": ["cfg = load_config()\n", "print_config(cfg)"]
              }
             ],
             "metadata": {},
             "nbformat": 4,
             "nbformat_minor": 5
            }
            """),
        ("<<key>>=<<value>>", "<<key>>=${<<KEY>>}"),
        ("json",), 0, True, CONFIG, CODE, "json",
    ),
    Family(
        "log.jsonl", "log", "de", "holdout",
        _t("""
            {"ts":"2026-09-14T10:02:11.006+02:00","level":"warn","msg":"Anmeldung am Upstream fehlgeschlagen, neuer Versuch","versuch":2}
            {"ts":"2026-09-14T10:02:11.214+02:00","level":"debug","msg":"Request-Header","headers":{"<<Key-Header>>":"<<value>>","Accept":"application/json"}}
            """),
        ('"<<value>>"', '"${<<KEY>>}"'),
        ("json",), 0, True, PROSE, LOG, "jsonl",
    ),
    Family(
        "http.rest_client", "http", "de", "holdout",
        _t("""
            ### Bestellungen abrufen (REST Client)
            @baseUrl = https://api.example.de/v2
            GET {{baseUrl}}/bestellungen?limit=50
            Accept: application/json
            <<Key-Header>>: <<value>>
            """),
        ("<<value>>", "{{$processEnv <<KEY>>}}"),
    ),
    Family(
        "env.systemd_de", "env", "de", "holdout",
        _t("""
            # /etc/abgleich/umgebung – vom systemd-Dienst geladen
            DIENST_NAME=abgleich
            DIENST_PORT=9100
            <<KEY>>='<<value>>'
            """),
        ("'<<value>>'", '"$(cat /run/secrets/<<key>>)"'),
    ),
    Family(
        "yaml.compose_override", "yaml", "en", "holdout",
        _t("""
            # docker-compose.override.yml
            services:
              worker:
                image: registry.example.com/worker:1.9
                environment:
                  <<KEY>>: "<<value>>"
                  LOG_LEVEL: info
            """),
        ('"<<value>>"', '"${<<KEY>>}"'),
        ("json",), 0, True, CONFIG, (), "yaml",
    ),
    Family(
        "json.vscode_launch", "json", "en", "holdout",
        _t("""
            {
              "version": "0.2.0",
              "configurations": [
                {
                  "name": "Debug worker",
                  "type": "node",
                  "request": "launch",
                  "program": "${workspaceFolder}/src/worker.js",
                  "env": { "<<KEY>>": "<<value>>" }
                }
              ]
            }
            """),
        ('"<<value>>"', '"${env:<<KEY>>}"'),
        ("json",), 0, True, CONFIG, (), "json",
    ),
    Family(
        "toml.export_de", "toml", "de", "holdout",
        _t("""
            # Zugangsdaten für den Exportdienst (lokal)
            [export]
            ziel = "sftp://dateien.example.de/eingang"
            intervall_minuten = 15

            [export.zugang]
            <<key>> = "<<value>>"
            """),
        ('"<<value>>"', '"${<<KEY>>}"'),
        ("json",), 0, True, CONFIG, (), "toml",
    ),
    Family(
        "hcl.terraform_variable", "hcl", "en", "holdout",
        _t("""
            variable "<<key>>" {
              description = "Credential for the upstream API"
              type        = string
              sensitive   = true
              default     = "<<value>>"
            }
            """),
        ('default     = "<<value>>"', "# set via TF_VAR_<<key>>"),
        ("json",), 0, True, INFRA,
    ),
    Family(
        "xml.schnittstelle_de", "xml", "de", "holdout",
        _t("""
            <?xml version="1.0" encoding="UTF-8"?>
            <!-- Verbindungsdaten für die Schnittstelle zum Lager -->
            <Schnittstelle>
              <Endpunkt>https://lager.example.de/api</Endpunkt>
              <<<KeyPascal>>><<value>></<<KeyPascal>>>
            </Schnittstelle>
            """),
        ("<<value>>", "${<<KEY>>}"),
        ("xml",), 0, True, CONFIG, (), "xml",
    ),
    Family(
        "properties.gradle", "properties", "en", "holdout",
        _t("""
            # gradle.properties
            org.gradle.jvmargs=-Xmx2g
            org.gradle.parallel=true
            <<keyCamel>>=<<value>>
            """),
        ("<<value>>", "${<<KEY>>}"),
    ),
    Family(
        "shell.cron_de", "shell", "de", "holdout",
        _t("""
            #!/bin/sh
            # Nächtliche Sicherung, per cron um 02:30
            set -eu
            <<KEY>>="<<value>>" ./sicherung.sh --ziel /mnt/sicherung --behalten 14
            """),
        ('"<<value>>"', '"$(cat /run/secrets/<<key>>)"'),
        (), 0, False, INFRA,
    ),
    Family(
        "dockerfile.go_build", "dockerfile", "en", "holdout",
        _t("""
            # syntax=docker/dockerfile:1
            FROM golang:1.23 AS build
            WORKDIR /src
            COPY . .
            RUN <<KEY>>=<<value>> go build -o /out/api ./cmd/api
            FROM gcr.io/distroless/base-debian12
            COPY --from=build /out/api /api
            """),
        ("RUN <<KEY>>=<<value>> go build", "RUN --mount=type=secret,id=<<key-kebab>> go build"),
        (), 0, False, INFRA,
    ),
    Family(
        "ci_yaml.gitlab_de", "ci_yaml", "de", "holdout",
        _t("""
            # Nächtlicher Export der Stammdaten
            stages: [export]
            stammdaten_export:
              stage: export
              image: python:3.12-slim
              variables:
                <<KEY>>: "<<value>>"
              script:
                - python -m export --ziel s3://stammdaten
              rules:
                - if: '$CI_PIPELINE_SOURCE == "schedule"'
            """),
        ('"<<value>>"', '"${CI_SECRET_<<KEY>>}"'),
        ("json",), 0, True, INFRA, (), "yaml",
    ),
    Family(
        "jupyter.ausgabe_de", "jupyter", "de", "holdout",
        _t(r"""
            {
             "cells": [
              {
               "cell_type": "code",
               "execution_count": 7,
               "metadata": {},
               "outputs": [
                {"name": "stdout", "output_type": "stream", "text": ["Verbindung wird aufgebaut …\n", "verwende <<key>>: <<value>>\n"]}
               ],
               "source": ["verbindung = verbinden(einstellungen)"]
              }
             ],
             "metadata": {},
             "nbformat": 4,
             "nbformat_minor": 5
            }
            """),
        ("<<key>>: <<value>>", "<<key>>: ${<<KEY>>}"),
        ("json",), 0, True, CONFIG, CODE, "json",
    ),
    Family(
        "log.syslog", "log", "en", "holdout",
        _t("""
            Sep 14 10:02:11 web-03 api[2211]: WARN upstream auth rejected, retrying (attempt 2)
            Sep 14 10:02:11 web-03 api[2211]: DEBUG outgoing request headers: Accept=application/json <<Key-Header>>=<<value>>
            """),
        ("<<value>>", "${<<KEY>>}"),
        (), 0, False, PROSE, LOG,
    ),
    Family(
        "http.webhook_update", "http", "en", "holdout",
        _t("""
            PUT /api/v3/webhooks/42 HTTP/2
            Host: hooks.example.com
            Content-Type: application/json
            <<Key-Header>>: <<value>>

            {"url": "https://ci.example.com/hook", "active": true}
            """),
        ("<<value>>", "{{$dotenv <<KEY>>}}"),
    ),
    _code(
        "code.python.settings", "en", "holdout", "python",
        """
        # Settings for the staging environment
        from pathlib import Path

        BASE_DIR = Path(__file__).resolve().parent.parent
        DEBUG = False
        ALLOWED_HOSTS = ["staging.example.com"]

        # TODO: move to the secret store before the release
        <<KEY>> = '<<value>>'
        """,
        ("'<<value>>'", 'env("<<KEY>>")'),
    ),
    _code(
        "code.javascript.module_de", "de", "holdout", "javascript",
        """
        // Konfiguration für den Export-Job
        module.exports = {
          zeitzone: "Europe/Berlin",
          batchGroesse: 500,
          <<keyCamel>>: `<<value>>`,
        };
        """,
        ("`<<value>>`", 'process.env.<<KEY>> ?? ""'),
        (),
    ),
    _code(
        "code.typescript.environment_de", "de", "holdout", "typescript",
        """
        // Umgebung: Produktion
        export const environment = {
          production: true,
          apiBaseUrl: "https://api.example.de",
          <<keyCamel>>: '<<value>>',
        };
        """,
        ("'<<value>>'", "import.meta.env.VITE_<<KEY>>"),
    ),
    _code(
        "code.go.struct_de", "de", "holdout", "go",
        """
        // Konfiguration des Abgleichdienstes
        var cfg = Config{
        \tEndpoint: "https://api.example.de/v1",
        \tTimeout:  30 * time.Second,
        \t<<KeyPascal>>: `<<value>>`,
        }
        """,
        ("`<<value>>`", 'os.Getenv("<<KEY>>")'),
        (),
    ),
    _code(
        "code.java.spring", "en", "holdout", "java",
        """
        // credentials for the legacy adapter (to be replaced)
        @Configuration
        public class LegacyAdapterConfig {
            @Bean
            public LegacyClient legacyClient() {
                return LegacyClient.builder()
                        .endpoint("https://legacy.example.com/soap")
                        .<<keyCamel>>("<<value>>")
                        .build();
            }
        }
        """,
        ('"<<value>>"', 'System.getenv("<<KEY>>")'),
    ),
    _code(
        "code.csharp.verbatim", "en", "holdout", "csharp",
        """
        // service options for the test setup
        var options = new ServiceOptions
        {
            Endpoint = new Uri("https://api.example.com/"),
            <<KeyPascal>> = @"<<value>>",
            Retries = 3,
        };
        """,
        ('@"<<value>>"', 'configuration["<<KeyPascal>>"]'),
        (),
    ),
    _code(
        "code.rust.raw_string", "en", "holdout", "rust",
        """
        // test configuration for the import service
        fn config() -> Config {
            Config {
                endpoint: "https://import.example.com".into(),
                <<key>>: r#"<<value>>"#.into(),
                retries: 3,
            }
        }
        """,
        ('r#"<<value>>"#.into()', 'std::env::var("<<KEY>>").unwrap_or_default()'),
        (),
    ),
    _code(
        "code.ruby.initializer_de", "de", "holdout", "ruby",
        """
        # Initialisierer für den Zahlungsanbieter
        Rails.application.configure do
          config.x.zahlung.endpunkt = "https://pay.example.de"
          config.x.zahlung.<<key>> = '<<value>>'
        end
        """,
        ("'<<value>>'", 'ENV["<<KEY>>"]'),
        (),
    ),
    _prose(
        "chat.en.incident", "chat", "en", "holdout",
        """
        Priya Nair 14:02
        Deployment failed again with 401 🙃

        Jonas Becker 14:05
        My bad, the old <<label>> expired. New one → <<value>>
        Can you retry the pipeline?
        """,
        ("<<value>>", "{{ <<key>> }} from the shared vault"),
    ),
    _prose(
        "chat.de.import", "chat", "de", "holdout",
        """
        Sabine Hoffmann 11:20
        Der Import bricht mit „unauthorized“ ab 😬

        Murat Yilmaz 11:24
        Ich hab den Zugang erneuert (<<label>>): <<value>>
        Bitte nicht ins Wiki kopieren.
        """,
        ("<<value>>", "liegt jetzt als {{ <<key>> }} im Team-Vault"),
    ),
    _prose(
        "ticket.en.portal", "ticket", "en", "holdout",
        """
        SUP-1182: Customer cannot log in to reporting portal
        Status: In Progress · Assignee: k.osei
        ---
        Comment (support-l2): Reset done. Temporary <<label>> for the customer is <<value>> — please ask them to change it after first login.
        """,
        ("<<value>>", "available to them via ${<<KEY>>} in the onboarding sheet"),
    ),
    _prose(
        "ticket.de.lager", "ticket", "de", "holdout",
        """
        SD-7740: Zugang für neue Kollegin im Lager
        Status: Erledigt – Bearbeiter: IT-Servicedesk
        ---
        Kommentar: Zugang eingerichtet. <<label>>: <<value>>. Muss beim ersten Login geändert werden.
        """,
        ("<<value>>", "siehe Variable ${<<KEY>>} im Onboarding-Skript"),
    ),
    _prose(
        "mail.en.vendor", "mail", "en", "holdout",
        """
        -------- Forwarded Message --------
        Subject: Re: access for vendor onboarding
        From: support@vendor.example
        To: procurement@example.com

        Hello,

        please find your <<label>> below. Store it securely.

        <<label>>: <<value>>

        Kind regards,
        Vendor Support
        """,
        ("<<value>>", "${<<KEY>>} (we will send the value separately)"),
    ),
    _prose(
        "mail.de.portal", "mail", "de", "holdout",
        """
        Betreff: WG: Ihr Zugang zum Lieferantenportal

        Sehr geehrte Damen und Herren,

        Ihre Zugangsdaten für das Lieferantenportal (<<label>>): <<value>>
        Aus Sicherheitsgründen empfehlen wir, diese E-Mail nach Kenntnisnahme zu löschen.

        Mit freundlichen Grüßen
        Ihr Portal-Team
        """,
        ("<<value>>", "${<<KEY>>} (wird Ihnen separat per Post zugestellt)"),
    ),
    # ── GOLD-D6 (both splits): database dumps and internal business figures ──
    _dump(
        "sql.mysqldump_settings", "en", "dev",
        """
        -- MySQL dump 10.13  Distrib 8.0.36, for Linux (x86_64)
        --
        -- Host: db-prod-01    Database: billing
        -- ------------------------------------------------------
        -- Server version       8.0.36

        /*!40101 SET NAMES utf8mb4 */;

        --
        -- Table structure for table `integration_settings`
        --

        DROP TABLE IF EXISTS `integration_settings`;
        CREATE TABLE `integration_settings` (
          `id` int NOT NULL AUTO_INCREMENT,
          `name` varchar(64) NOT NULL,
          `value` text NOT NULL,
          `updated_at` datetime NOT NULL,
          PRIMARY KEY (`id`)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

        --
        -- Dumping data for table `integration_settings`
        --

        LOCK TABLES `integration_settings` WRITE;
        INSERT INTO `integration_settings` VALUES (1,'export.endpoint','https://api.example.com/v2','2026-09-14 08:12:44'),(2,'<<key>>','<<value>>','2026-09-14 08:12:44'),(3,'export.batch_size','500','2026-09-14 08:12:44');
        UNLOCK TABLES;

        -- Dump completed on 2026-09-14  8:13:02
        """,
        ("'<<value>>'", "'${<<KEY>>}'"),
    ),
    _dump(
        "sql.pg_dump_de", "de", "dev",
        """
        --
        -- PostgreSQL database dump
        --

        -- Dumped from database version 16.4
        -- Dumped by pg_dump version 16.4
        -- Sicherung der ERP-Datenbank, nächtlicher Lauf

        SET statement_timeout = 0;
        SET client_encoding = 'UTF8';
        SET standard_conforming_strings = on;

        --
        -- Name: schnittstellen; Type: TABLE; Schema: public; Owner: erp
        --

        CREATE TABLE public.schnittstellen (
            id integer NOT NULL,
            bezeichnung text NOT NULL,
            zugangsdaten text NOT NULL,
            geaendert_am timestamp without time zone NOT NULL
        );

        --
        -- Data for Name: schnittstellen; Type: TABLE DATA; Schema: public; Owner: erp
        --

        INSERT INTO public.schnittstellen (id, bezeichnung, zugangsdaten, geaendert_am) VALUES (1, 'Lieferantenportal – <<label>>', '<<value>>', '2026-09-14 07:55:10');
        INSERT INTO public.schnittstellen (id, bezeichnung, zugangsdaten, geaendert_am) VALUES (2, 'Lagerverwaltung', 'siehe Vault', '2026-09-14 07:55:10');

        --
        -- PostgreSQL database dump complete
        --
        """,
        ("'<<value>>'", "current_setting('erp.<<key>>')"),
    ),
    _prose(
        "mail.en.board_update", "mail", "en", "dev",
        """
        From: Dana Whitfield <dana.whitfield@example.com>
        To: leadership@example.com
        Subject: CONFIDENTIAL – Q3 numbers before the board call
        Date: Thu, 01 Oct 2026 18:40:02 +0200

        Hi all,

        preliminary Q3 figures, internal only until the earnings release:

        Revenue: EUR 48.3m (plan 46.9m, +3% vs. forecast)
        Gross margin: 61%
        EBITDA: EUR 9.8m
        FY2026 forecast: EUR 192m revenue

        The finance dashboard refresh still uses the <<label>> from the runbook: <<value>>

        Dana
        """,
        ("<<value>>", "(in the vault as <<key>>, the job reads ${<<KEY>>})"),
        METRIC,
    ),
    _prose(
        "ticket.de.controlling", "ticket", "de", "dev",
        """
        Ticket #31877 – Controlling-Export für die Vorstandsvorlage
        Priorität: mittel · Komponente: bi-export · Vertraulichkeit: intern

        Beschreibung:
        Für die Vorstandsvorlage Q3 werden diese Kennzahlen aus dem Data Warehouse benötigt (Stand 30.09.):
        Umsatz: 48.300.000 EUR (Plan 46,9 Mio. EUR)
        Rohertragsmarge: 61,4 %
        EBITDA-Marge: 20,2 %
        Der Export-Job meldet sich mit diesem Zugang an (<<label>>): <<value>>
        """,
        ("<<value>>", "${<<KEY>>} aus der Umgebung des Export-Jobs"),
        METRIC,
    ),
    _dump(
        "sql.sqlite_dump", "en", "holdout",
        """
        PRAGMA foreign_keys=OFF;
        BEGIN TRANSACTION;
        CREATE TABLE app_settings (name TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at TEXT);
        INSERT INTO app_settings VALUES('sync.target','https://hooks.example.com/orders','2026-08-30T10:02:11Z');
        INSERT INTO app_settings VALUES('<<key>>','<<value>>','2026-08-30T10:02:11Z');
        CREATE TABLE sync_runs (id INTEGER PRIMARY KEY, started TEXT, status TEXT);
        INSERT INTO sync_runs VALUES(1,'2026-08-30T10:05:00Z','ok');
        COMMIT;
        """,
        ("'<<value>>'", "'env:<<KEY>>'"),
    ),
    _dump(
        "sql.mariadb_dump_de", "de", "holdout",
        """
        -- MariaDB dump 10.19  Distrib 10.11.8-MariaDB, for debian-linux-gnu (x86_64)
        --
        -- Host: localhost    Database: warenwirtschaft
        -- ------------------------------------------------------
        -- Sicherung vom 14.09.2026 (Mandantenkonfiguration)

        DROP TABLE IF EXISTS `mandanten_konfiguration`;
        CREATE TABLE `mandanten_konfiguration` (
          `mandant` char(4) NOT NULL,
          `schluessel` varchar(64) NOT NULL,
          `wert` text NOT NULL,
          PRIMARY KEY (`mandant`,`schluessel`)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_german2_ci;

        LOCK TABLES `mandanten_konfiguration` WRITE;
        INSERT INTO `mandanten_konfiguration` (`mandant`, `schluessel`, `wert`) VALUES ('0001','waehrung','EUR'),('0001','<<key>>','<<value>>'),('0002','waehrung','CHF');
        UNLOCK TABLES;

        -- Dump completed on 2026-09-14  2:00:41
        """,
        ("'<<value>>'", "'${<<KEY>>}'"),
    ),
    _prose(
        "chat.en.finance", "chat", "en", "holdout",
        """
        Marcus Lee 17:48
        heads-up before the all-hands: H1 revenue landed at EUR 31.2m, net margin 8.5%, and the salary band for the new team leads is 95–110k 🤫

        Elena Rossi 17:52
        thanks, keep that out of #general. Also the BI sync needs the <<label>> again: <<value>>
        """,
        ("<<value>>", "{{ <<key>> }} from the finance vault"),
        METRIC,
    ),
    _prose(
        "mail.de.budgetklausur", "mail", "de", "holdout",
        """
        Betreff: VERTRAULICH: Forecast 2027 und Gehaltsrunde

        Liebe Kolleginnen und Kollegen,

        vorab die internen Eckwerte für die Budgetklausur:
        Forecast Umsatz 2027: 212 Mio. EUR
        Deckungsbeitrag: 18,6 %
        Gehaltsbudget neu: 4,5 %

        Für den Planungs-Export bitte diesen Zugang verwenden (<<label>>): <<value>>

        Viele Grüße
        Thomas Brandt, Finanzen
        """,
        ("<<value>>", "${<<KEY>>} (kommt separat vom Controlling)"),
        METRIC,
    ),
)


PROFILES = {
    "dlp_anthropic_key": Profile("llm.anthropic.api_key", "API_KEY", "secret", "anthropic_api_key", "Anthropic API key", "Anthropic-API-Schlüssel"),
    "dlp_openai_key": Profile("llm.openai.api_key", "API_KEY", "secret", "openai_api_key", "OpenAI API key", "OpenAI-API-Schlüssel"),
    "dlp_openai_legacy": Profile("llm.openai.api_key", "API_KEY", "secret", "openai_api_key", "legacy OpenAI API key", "alter OpenAI-API-Schlüssel"),
    "dlp_openai_svc": Profile("llm.openai.api_key", "API_KEY", "secret", "openai_service_account_key", "OpenAI service account key", "OpenAI-Service-Account-Key"),
    "dlp_huggingface": Profile("llm.huggingface.token", "API_KEY", "secret", "hf_token", "Hugging Face token", "Hugging-Face-Token"),
    "dlp_groq_key": Profile("llm.groq.api_key", "API_KEY", "secret", "groq_api_key", "Groq API key", "Groq-API-Key"),
    "dlp_xai_key": Profile("llm.xai.api_key", "API_KEY", "secret", "xai_api_key", "xAI API key", "xAI-API-Key"),
    "dlp_replicate": Profile("llm.replicate.api_token", "API_KEY", "secret", "replicate_api_token", "Replicate API token", "Replicate-API-Token"),
    "dlp_cohere_key": Profile("llm.cohere.api_key", "API_KEY", "secret", "cohere_api_key", "Cohere API key", "Cohere-API-Schlüssel"),
    "dlp_perplexity_key": Profile(
        "llm.perplexity.api_key", "API_KEY", "secret", "perplexity_api_key", "Perplexity API key", "Perplexity-API-Schlüssel"
    ),
    "dlp_deepseek_key": Profile("llm.deepseek.api_key", "API_KEY", "secret", "deepseek_api_key", "DeepSeek API key", "DeepSeek-API-Schlüssel"),
    "dlp_openrouter_key": Profile(
        "llm.openrouter.api_key", "API_KEY", "secret", "openrouter_api_key", "OpenRouter API key", "OpenRouter-API-Schlüssel"
    ),
    "dlp_fireworks_key": Profile(
        "llm.fireworks.api_key", "API_KEY", "secret", "fireworks_api_key", "Fireworks AI API key", "Fireworks-AI-API-Schlüssel"
    ),
    "dlp_langsmith_key": Profile(
        "llm.langsmith.api_key", "API_KEY", "secret", "langsmith_api_key", "LangSmith API key", "LangSmith-API-Schlüssel"
    ),
    "dlp_pinecone_key": Profile(
        "llm.pinecone.api_key", "API_KEY", "secret", "pinecone_api_key", "Pinecone API key", "Pinecone-API-Schlüssel"
    ),
    "dlp_elevenlabs_key": Profile(
        "llm.elevenlabs.api_key", "API_KEY", "secret", "elevenlabs_api_key", "ElevenLabs API key", "ElevenLabs-API-Schlüssel"
    ),
    "dlp_azure_openai_key": Profile(
        "llm.azure_openai.api_key", "API_KEY", "secret", "azure_openai_api_key", "Azure OpenAI API key", "Azure-OpenAI-API-Schlüssel"
    ),
    "dlp_wandb_key": Profile(
        "llm.wandb.api_key", "API_KEY", "secret", "wandb_api_key", "Weights & Biases API key", "Weights-&-Biases-API-Schlüssel"
    ),
    "dlp_assemblyai_key": Profile(
        "llm.assemblyai.api_key", "API_KEY", "secret", "assemblyai_api_key", "AssemblyAI API key", "AssemblyAI-API-Schlüssel"
    ),
    "dlp_deepgram_key": Profile(
        "llm.deepgram.api_key", "API_KEY", "secret", "deepgram_api_key", "Deepgram API key", "Deepgram-API-Schlüssel"
    ),
    "dlp_aws_access_key": Profile("cloud.aws.access_key_id", "CLOUD_KEY", "secret", "aws_access_key_id", "AWS access key ID", "AWS-Access-Key-ID"),
    "dlp_aws_secret_key": Profile("cloud.aws.secret_access_key", "CLOUD_KEY", "secret", "aws_secret_access_key", "AWS secret access key", "AWS-Secret-Access-Key"),
    "dlp_azure_storage_account_key": Profile(
        "cloud.azure.storage_account_key", "CLOUD_KEY", "secret", "azure_storage_connection_string",
        "Azure Storage connection string", "Azure-Storage-Verbindungszeichenfolge",
        {
            "azure_storage_account_key": (
                "DefaultEndpointsProtocol=https;AccountName=stacmedata01;AccountKey=<<value>>;"
                "EndpointSuffix=core.windows.net"
            )
        },
    ),
    "dlp_azure_entra_client_secret": Profile(
        "cloud.azure.entra_client_secret", "CLOUD_KEY", "secret", "azure_client_secret", "Entra ID client secret",
        "Entra-ID-Client-Secret",
    ),
    "dlp_alibaba_access_key_id": Profile(
        "cloud.alibaba.access_key", "CLOUD_KEY", "secret", "alibaba_cloud_access_key_id", "Alibaba Cloud AccessKey ID",
        "Alibaba-Cloud-AccessKey-ID",
    ),
    "dlp_alibaba_secret_key": Profile(
        "cloud.alibaba.access_key", "CLOUD_KEY", "secret", "alibaba_cloud_access_key_secret",
        "Alibaba Cloud AccessKey secret", "Alibaba-Cloud-AccessKey-Secret",
    ),
    "dlp_aws_bedrock_api_key": Profile(
        "cloud.aws.bedrock_api_key", "CLOUD_KEY", "secret", "aws_bearer_token_bedrock", "Amazon Bedrock API key",
        "Amazon-Bedrock-API-Schlüssel",
    ),
    "dlp_ibm_cloud_api_key": Profile(
        "cloud.ibm.credentials", "CLOUD_KEY", "secret", "ibm_cloud_apikey", "IBM Cloud API key",
        "IBM-Cloud-API-Schlüssel",
    ),
    "dlp_atlassian_api_token": Profile(
        "saas.atlassian.api_token", "API_KEY", "secret", "atlassian_api_token", "Atlassian API token",
        "Atlassian-API-Token",
    ),
    "dlp_atlassian_legacy_api_token": Profile(
        "saas.atlassian.api_token", "API_KEY", "secret", "jira_api_token", "Jira API token", "Jira-API-Token",
    ),
    "dlp_notion_api_token": Profile(
        "saas.notion.api_token", "API_KEY", "secret", "notion_api_token", "Notion integration secret",
        "Notion-Integrations-Secret",
    ),
    "dlp_linear_api_key": Profile(
        "saas.linear.secret", "API_KEY", "secret", "linear_api_key", "Linear API key", "Linear-API-Schlüssel",
    ),
    "dlp_linear_client_secret": Profile(
        "saas.linear.secret", "API_KEY", "secret", "linear_client_secret", "Linear OAuth client secret",
        "Linear-OAuth-Client-Secret",
    ),
    "dlp_airtable_pat": Profile(
        "saas.airtable.token", "API_KEY", "secret", "airtable_api_token", "Airtable access token",
        "Airtable-Zugriffstoken",
    ),
    "dlp_airtable_api_key": Profile(
        "saas.airtable.token", "API_KEY", "secret", "airtable_api_key", "Airtable API key", "Airtable-API-Schlüssel",
    ),
    "dlp_postman_api_key": Profile(
        "saas.postman.api_token", "API_KEY", "secret", "postman_api_key", "Postman API key", "Postman-API-Schlüssel",
    ),
    "dlp_mapbox_secret_token": Profile(
        "saas.mapbox.secret_token", "API_KEY", "secret", "mapbox_secret_token", "Mapbox secret token",
        "Mapbox-Secret-Token",
    ),
    "dlp_google_api_key": Profile("cloud.gcp.api_key", "CLOUD_KEY", "secret", "google_maps_api_key", "Google Maps API key", "Google-Maps-API-Schlüssel"),
    "dlp_google_oauth_token": Profile("cloud.gcp.oauth_access_token", "CLOUD_KEY", "secret", "google_access_token", "Google OAuth access token", "Google-OAuth-Access-Token"),
    "dlp_gcp_client_secret": Profile("cloud.gcp.oauth_client_secret", "CLOUD_KEY", "secret", "google_client_secret", "Google OAuth client secret", "Google-OAuth-Client-Secret"),
    "dlp_github_token": Profile("vcs.github.token", "SECRET_TOKEN", "secret", "github_token", "GitHub token", "GitHub-Token"),
    "dlp_github_pat": Profile("vcs.github.fine_grained_pat", "SECRET_TOKEN", "secret", "gh_token", "GitHub fine-grained token", "GitHub-Fine-grained-Token"),
    "dlp_gitlab_pat": Profile("vcs.gitlab.pat", "SECRET_TOKEN", "secret", "gitlab_token", "GitLab access token", "GitLab-Zugriffstoken"),
    "dlp_gitlab_token": Profile("vcs.gitlab.token", "SECRET_TOKEN", "secret", "gitlab_deploy_token", "GitLab deploy token", "GitLab-Deploy-Token"),
    "dlp_gitlab_oauth_secret": Profile(
        "vcs.gitlab.oauth_app_secret", "API_KEY", "secret", "gitlab_oauth_secret", "GitLab OAuth application secret",
        "GitLab-OAuth-Anwendungs-Secret",
    ),
    "dlp_npm_token": Profile("registry.npm.access_token", "SECRET_TOKEN", "secret", "npm_token", "npm token", "npm-Token"),
    # P05: DevOps and package registries.
    "dlp_jfrog_token": Profile(
        "registry.jfrog.artifactory", "SECRET_TOKEN", "secret", "artifactory_api_key", "Artifactory API key",
        "Artifactory-API-Schlüssel",
    ),
    "dlp_pypi_token": Profile(
        "registry.pypi.upload_token", "SECRET_TOKEN", "secret", "pypi_api_token", "PyPI API token", "PyPI-API-Token"
    ),
    "dlp_rubygems_token": Profile(
        "registry.rubygems.api_token", "SECRET_TOKEN", "secret", "gem_host_api_key", "RubyGems API key",
        "RubyGems-API-Schlüssel",
    ),
    "dlp_terraform_cloud_token": Profile(
        "devops.terraform_cloud.token", "SECRET_TOKEN", "secret", "tfe_token", "Terraform Cloud API token",
        "Terraform-Cloud-API-Token",
    ),
    "dlp_pulumi_token": Profile(
        "devops.pulumi.api_token", "SECRET_TOKEN", "secret", "pulumi_access_token", "Pulumi access token",
        "Pulumi-Zugriffstoken",
    ),
    "dlp_vault_token": Profile("devops.vault.token", "SECRET_TOKEN", "secret", "vault_token", "Vault token", "Vault-Token"),
    "dlp_doppler_token": Profile(
        "devops.doppler.api_token", "SECRET_TOKEN", "secret", "doppler_token", "Doppler token", "Doppler-Token"
    ),
    "dlp_vault_legacy_token": Profile(
        "devops.vault.token", "SECRET_TOKEN", "secret", "vault_token", "Vault token", "Vault-Token"
    ),
    "dlp_dockerhub_token": Profile(
        "registry.dockerhub.access_token", "SECRET_TOKEN", "secret", "dockerhub_token", "Docker Hub access token",
        "Docker-Hub-Zugriffstoken",
    ),
    "dlp_cratesio_token": Profile(
        "registry.cratesio.api_token", "SECRET_TOKEN", "secret", "cargo_registry_token", "crates.io API token",
        "crates.io-API-Token",
    ),
    "dlp_packagist_token": Profile(
        "registry.packagist.token", "SECRET_TOKEN", "secret", "packagist_token", "Private Packagist token",
        "Private-Packagist-Token",
    ),
    # P06: CI and hosting.
    "dlp_bitbucket_client_secret": Profile(
        "vcs.bitbucket.client_secret", "API_KEY", "secret", "bitbucket_client_secret", "Bitbucket client secret",
        "Bitbucket-Client-Secret",
    ),
    "dlp_azure_devops_pat": Profile(
        "vcs.azure_devops.pat", "SECRET_TOKEN", "secret", "azure_devops_pat", "Azure DevOps PAT", "Azure-DevOps-PAT"
    ),
    "dlp_azure_devops_legacy_pat": Profile(
        "vcs.azure_devops.pat", "SECRET_TOKEN", "secret", "azure_devops_pat", "Azure DevOps PAT", "Azure-DevOps-PAT"
    ),
    "dlp_circleci_token": Profile(
        "ci.circleci.api_token", "SECRET_TOKEN", "secret", "circleci_token", "CircleCI API token", "CircleCI-API-Token"
    ),
    "dlp_circleci_legacy_token": Profile(
        "ci.circleci.api_token", "SECRET_TOKEN", "secret", "circleci_token", "CircleCI API token", "CircleCI-API-Token"
    ),
    "dlp_travis_token": Profile(
        "ci.travisci.access_token", "SECRET_TOKEN", "secret", "travis_api_token", "Travis CI API token", "Travis-CI-API-Token"
    ),
    "dlp_vercel_token": Profile(
        "hosting.vercel.access_token", "CLOUD_KEY", "secret", "vercel_token", "Vercel access token", "Vercel-Zugriffstoken"
    ),
    "dlp_vercel_legacy_token": Profile(
        "hosting.vercel.access_token", "CLOUD_KEY", "secret", "vercel_token", "Vercel access token", "Vercel-Zugriffstoken"
    ),
    "dlp_netlify_token": Profile(
        "hosting.netlify.access_token", "CLOUD_KEY", "secret", "netlify_auth_token", "Netlify access token",
        "Netlify-Zugriffstoken",
    ),
    "dlp_netlify_legacy_token": Profile(
        "hosting.netlify.access_token", "CLOUD_KEY", "secret", "netlify_auth_token", "Netlify access token",
        "Netlify-Zugriffstoken",
    ),
    "dlp_flyio_token": Profile(
        "hosting.flyio.access_token", "CLOUD_KEY", "secret", "fly_api_token", "Fly.io API token", "Fly.io-API-Token",
    ),
    "dlp_flyio_macaroon_token": Profile(
        "hosting.flyio.access_token", "CLOUD_KEY", "secret", "fly_api_token", "Fly.io API token", "Fly.io-API-Token",
    ),
    "dlp_heroku_api_key": Profile(
        "hosting.heroku.api_key", "CLOUD_KEY", "secret", "heroku_api_key", "Heroku API key", "Heroku-API-Schlüssel",
    ),
    "dlp_heroku_legacy_api_key": Profile(
        "hosting.heroku.api_key", "CLOUD_KEY", "secret", "heroku_api_key", "Heroku API key", "Heroku-API-Schlüssel",
    ),
    "dlp_render_api_key": Profile(
        "hosting.render.api_key", "CLOUD_KEY", "secret", "render_api_key", "Render API key", "Render-API-Schlüssel",
    ),
    "dlp_railway_token": Profile(
        "hosting.railway.api_token", "CLOUD_KEY", "secret", "railway_token", "Railway token", "Railway-Token",
    ),
    "dlp_cloudflare_api_key": Profile(
        "hosting.cloudflare.api_key", "CLOUD_KEY", "secret", "cloudflare_api_token", "Cloudflare API token",
        "Cloudflare-API-Token",
    ),
    "dlp_cloudflare_origin_ca_key": Profile(
        "hosting.cloudflare.api_key", "CLOUD_KEY", "secret", "cloudflare_origin_ca_key", "Cloudflare Origin CA key",
        "Cloudflare-Origin-CA-Schlüssel",
    ),
    "dlp_digitalocean_token": Profile(
        "hosting.digitalocean.token", "CLOUD_KEY", "secret", "digitalocean_access_token", "DigitalOcean access token",
        "DigitalOcean-Zugriffstoken",
    ),
    # P07: observability.
    "dlp_datadog_api_key": Profile(
        "observability.datadog.access_token", "API_KEY", "secret", "datadog_api_key", "Datadog API key",
        "Datadog-API-Schlüssel",
    ),
    "dlp_newrelic_user_api_key": Profile(
        "observability.newrelic.key", "API_KEY", "secret", "newrelic_user_key", "New Relic user key",
        "New-Relic-User-Key",
    ),
    "dlp_newrelic_insert_key": Profile(
        "observability.newrelic.key", "API_KEY", "secret", "newrelic_insert_key", "New Relic insert key",
        "New-Relic-Insert-Key",
    ),
    "dlp_newrelic_license_key": Profile(
        "observability.newrelic.key", "API_KEY", "secret", "new_relic_license_key", "New Relic license key",
        "New-Relic-Lizenzschlüssel",
    ),
    "dlp_newrelic_legacy_license_key": Profile(
        "observability.newrelic.key", "API_KEY", "secret", "new_relic_license_key", "New Relic license key",
        "New-Relic-Lizenzschlüssel",
    ),
    "dlp_sentry_user_token": Profile(
        "observability.sentry.token", "SECRET_TOKEN", "secret", "sentry_auth_token", "Sentry auth token",
        "Sentry-Auth-Token",
    ),
    "dlp_sentry_org_token": Profile(
        "observability.sentry.token", "SECRET_TOKEN", "secret", "sentry_auth_token", "Sentry auth token",
        "Sentry-Auth-Token",
    ),
    "dlp_sentry_auth_token": Profile(
        "observability.sentry.token", "SECRET_TOKEN", "secret", "sentry_auth_token", "Sentry auth token",
        "Sentry-Auth-Token",
    ),
    "dlp_sentry_dsn_secret": Profile(
        "observability.sentry.dsn_secret", "API_KEY", "secret", "sentry_dsn", "Sentry DSN", "Sentry-DSN",
        "https://3f9c1e7a2b4d4c6e8a0b1c2d3e4f5a6b:<<value>>@o450123.ingest.sentry.io/5512345",
    ),
    "dlp_grafana_api_key": Profile(
        "observability.grafana.token", "SECRET_TOKEN", "secret", "grafana_api_key", "Grafana API key",
        "Grafana-API-Schlüssel",
    ),
    "dlp_grafana_cloud_token": Profile(
        "observability.grafana.token", "SECRET_TOKEN", "secret", "grafana_cloud_token", "Grafana Cloud token",
        "Grafana-Cloud-Token",
    ),
    "dlp_grafana_service_account_token": Profile(
        "observability.grafana.token", "SECRET_TOKEN", "secret", "grafana_service_account_token",
        "Grafana service account token", "Grafana-Dienstkonto-Token",
    ),
    "dlp_dynatrace_token": Profile(
        "observability.dynatrace.api_token", "SECRET_TOKEN", "secret", "dynatrace_api_token", "Dynatrace API token",
        "Dynatrace-API-Token",
    ),
    "dlp_splunk_hec_token": Profile(
        "observability.splunk.hec_token", "SECRET_TOKEN", "secret", "splunk_hec_token", "Splunk HEC token",
        "Splunk-HEC-Token",
    ),
    "dlp_elastic_api_key": Profile(
        "observability.elastic.api_key", "API_KEY", "secret", "elastic_api_key", "Elastic API key",
        "Elastic-API-Schlüssel",
    ),
    "dlp_honeycomb_api_key": Profile(
        "observability.honeycomb.api_key", "API_KEY", "secret", "honeycomb_api_key", "Honeycomb API key",
        "Honeycomb-API-Schlüssel",
    ),
    "dlp_pagerduty_api_key": Profile(
        "observability.pagerduty.api_key", "API_KEY", "secret", "pagerduty_api_key", "PagerDuty API key",
        "PagerDuty-API-Schlüssel",
    ),
    "dlp_stripe_key": Profile("payment.stripe.secret_key", "PAYMENT_KEY", "secret", "stripe_secret_key", "Stripe secret key", "Stripe-Secret-Key"),
    "dlp_stripe_webhook": Profile("payment.stripe.webhook_secret", "PAYMENT_KEY", "secret", "stripe_webhook_secret", "Stripe webhook secret", "Stripe-Webhook-Secret"),
    "dlp_slack_token": Profile("comm.slack.token", "SECRET_TOKEN", "secret", "slack_token", "Slack token", "Slack-Token"),
    "dlp_slack_app_token": Profile("comm.slack.app_config_token", "SECRET_TOKEN", "secret", "slack_app_token", "Slack app token", "Slack-App-Token"),
    "dlp_discord_token": Profile("comm.discord.bot_token", "SECRET_TOKEN", "secret", "discord_bot_token", "Discord bot token", "Discord-Bot-Token"),
    "dlp_eth_private_key": Profile("crypto.ethereum.private_key", "CRYPTO_KEY", "secret", "wallet_private_key", "wallet private key", "Wallet-Private-Key"),
    "dlp_btc_wif": Profile("crypto.bitcoin.wif", "CRYPTO_KEY", "secret", "btc_wif_key", "Bitcoin WIF key", "Bitcoin-WIF-Schlüssel"),
    "dlp_bip32_extended_private_key": Profile("crypto.bitcoin.extended_private_key", "CRYPTO_KEY", "secret", "wallet_xprv", "wallet extended private key", "erweiterter privater Wallet-Schlüssel"),
    # The ciphertext counts only inside its keystore (kdf and mac), so prose carries the whole file.
    "dlp_eth_keystore_ciphertext": Profile(
        "crypto.ethereum.keystore", "CRYPTO_KEY", "fragment", "eth_keystore", "Ethereum keystore", "Ethereum-Keystore",
        '{"version": 3, "crypto": {"cipher": "aes-128-ctr", "ciphertext": "<<value>>", "kdf": "scrypt", '
        '"mac": "517ead924a9d0dc3124507e3393d175ce3ff7c1e96529c6c555ce9e51205e9b2"}}',
    ),
    "dlp_solana_keypair": Profile("crypto.solana.keypair", "CRYPTO_KEY", "secret", "solana_keypair", "Solana keypair", "Solana-Keypair"),
    "dlp_electrum_seed": Profile("crypto.bitcoin.electrum_seed", "CRYPTO_KEY", "secret", "electrum_seed", "Electrum seed", "Electrum-Seed"),
    "dlp_monero_seed": Profile("crypto.monero.seed", "CRYPTO_KEY", "secret", "monero_seed", "Monero seed", "Monero-Seed"),
    "dlp_cardano_signing_key": Profile("crypto.cardano.signing_key", "CRYPTO_KEY", "secret", "cardano_signing_key", "Cardano signing key", "Cardano-Signierschlüssel"),
    "dlp_bip39_seed_phrase": Profile("crypto.bip39.seed_phrase", "CRYPTO_KEY", "secret", "wallet_mnemonic", "wallet seed phrase", "Seed-Phrase der Wallet"),
    "dlp_private_key_block": Profile("key.pem_private_key", "PRIVATE_KEY", "secret", "tls_private_key", "TLS private key", "privater TLS-Schlüssel"),
    "dlp_private_key_header": Profile("key.pem_private_key", "PRIVATE_KEY", "fragment", "ssh_private_key", "SSH private key", "privater SSH-Schlüssel"),
    "dlp_jwk_private_key": Profile(
        "key.jwk_private_key", "PRIVATE_KEY", "secret", "signing_jwk", "private signing JWK", "privater Signatur-JWK",
    ),
    "dlp_wireguard_private_key": Profile(
        "key.wireguard_private_key", "PRIVATE_KEY", "secret", "wireguard_private_key", "WireGuard private key",
        "privater WireGuard-Schlüssel",
    ),
    "dlp_openvpn_static_key": Profile(
        "key.openvpn_static_key", "CRYPTO_KEY", "secret", "openvpn_tls_auth_key", "OpenVPN tls-auth key",
        "OpenVPN-tls-auth-Schlüssel",
    ),
    "dlp_ipsec_psk": Profile(
        "key.ipsec_psk", "CRYPTO_KEY", "secret", "ipsec_secrets", "IPsec pre-shared key", "IPsec-Pre-Shared-Key",
        '%any %any : PSK "<<value>>"',
    ),
    "dlp_symmetric_key": Profile(
        "key.symmetric_key", "CRYPTO_KEY", "secret", "encryption_key", "encryption key", "Verschlüsselungsschlüssel"
    ),
    "dlp_laravel_app_key": Profile(
        "key.symmetric_key", "CRYPTO_KEY", "secret", "app_key", "Laravel app key", "Laravel-App-Key",
    ),
    "dlp_django_secret_key": Profile(
        "key.symmetric_key", "CRYPTO_KEY", "secret", "django_secret_key", "Django secret key", "Django-Secret-Key",
    ),
    "dlp_rails_secret_key_base": Profile(
        "key.symmetric_key", "CRYPTO_KEY", "secret", "secret_key_base", "Rails secret_key_base",
        "Rails-secret_key_base",
    ),
    "dlp_jwt_token": Profile("token.jwt", "SECRET_TOKEN", "secret", "id_token", "ID token", "ID-Token"),
    "dlp_credential_in_url": Profile(
        "credential.url_query_secret", "CREDENTIAL", "secret", "export_url", "export link", "Export-Link",
        "https://api.example.com/v1/export?format=csv&api_key=<<value>>",
    ),
    "dlp_env_var_secret": Profile("credential.secret_assignment", "CREDENTIAL", "secret", "service_secret", "service secret", "Dienst-Secret"),
    "dlp_password_assignment": Profile("credential.password_assignment", "CREDENTIAL", "secret", "db_password", "database password", "Datenbank-Passwort"),
    "dlp_generic_credential_assignment": Profile("credential.secret_assignment", "CREDENTIAL", "secret", "client_secret", "client secret", "Client-Secret"),
    "dlp_prose_password": Profile("credential.password_assignment", "CREDENTIAL", "handover", "db_password", "database password", "Datenbank-Passwort"),
    "dlp_prose_secret": Profile("credential.secret_assignment", "CREDENTIAL", "handover", "client_secret", "client secret", "Client-Secret"),
    "dlp_bearer_token": Profile(
        "credential.http_bearer", "SECRET_TOKEN", "secret", "authorization", "access token", "Access-Token", "Bearer <<value>>"
    ),
    "dlp_basic_auth": Profile(
        "credential.http_basic_auth", "CREDENTIAL", "secret", "proxy_authorization", "proxy credentials", "Proxy-Zugangsdaten",
        "Basic <<value>>",
    ),
    "dlp_signed_url_signature": Profile(
        "credential.signed_url_signature", "CREDENTIAL", "secret", "report_url", "download link", "Download-Link",
        "https://reports.s3.eu-central-1.amazonaws.com/q3.pdf?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Expires=900&X-Amz-Signature=<<value>>",
    ),
    "dlp_auth_url_token": Profile(
        "credential.auth_url", "CREDENTIAL", "secret", "reset_link", "password reset link", "Link zum Zurücksetzen",
        "https://app.example.com/reset-password/<<value>>",
    ),
    "dlp_otp_secret": Profile(
        "credential.otp_secret", "CREDENTIAL", "secret", "otp_uri", "authenticator URI", "Authenticator-URI",
        "otpauth://totp/ACME:ada@example.com?secret=<<value>>&issuer=ACME",
    ),
    "dlp_session_cookie": Profile(
        "credential.session_cookie", "CREDENTIAL", "secret", "session_cookie", "session cookie", "Session-Cookie",
        {
            "java_session_id": "JSESSIONID=<<value>>",
            "php_session_id": "PHPSESSID=<<value>>",
            "express_session_id": "connect.sid=<<value>>",
            "laravel_session": "laravel_session=<<value>>",
        },
    ),
    "dlp_csrf_token": Profile("credential.csrf_token", "SECRET_TOKEN", "secret", "csrf_token", "CSRF token", "CSRF-Token"),
    "dlp_password_hash": Profile("credential.password_hash", "PASSWORD_HASH", "secret", "password_hash", "password hash", "Passwort-Hash"),
    "dlp_url_userinfo_password": Profile(
        "credential.url_userinfo", "CREDENTIAL", "secret", "database_url", "database URL", "Datenbank-URL",
        "postgres://app:<<value>>@db.internal:5432/app",
    ),
    "dlp_url_userinfo_token": Profile(
        "credential.url_userinfo_token", "SECRET_TOKEN", "secret", "git_remote", "repository URL", "Repository-URL",
        "https://<<value>>:x-oauth-basic@github.com/acme/app.git",
    ),
    "dlp_connection_string_password": Profile(
        "credential.connection_string", "CREDENTIAL", "secret", "connection_string", "connection string",
        "Verbindungszeichenfolge", "Server=db.internal;Database=app;User Id=app;Password=<<value>>;",
    ),
    "dlp_ldap_bind_password": Profile(
        "credential.ldap_bind_password", "CREDENTIAL", "secret", "ldap_bind", "LDAP bind", "LDAP-Bind",
        "ldapsearch -x -D cn=svc,dc=acme,dc=org -w <<value>>",
    ),
    "dlp_cli_password": Profile(
        "credential.cli_password", "CREDENTIAL", "secret", "upload_command", "curl upload command",
        "curl-Upload-Befehl",
        {
            "curl_user_password": "curl -u ci-deploy:<<value>> -T build.tgz https://nexus.example.com/repository/raw/",
            "cli_password_env_ref": "curl -u ci-deploy:<<value>> -T build.tgz https://nexus.example.com/repository/raw/",
        },
    ),
    "dlp_netrc_password": Profile(
        "credential.file.netrc", "CREDENTIAL", "secret", "netrc_entry", "netrc entry", "netrc-Eintrag",
        "machine artifacts.example.com login ci-deploy password <<value>>",
    ),
    "dlp_docker_config_auth": Profile(
        "credential.file.docker_config", "CREDENTIAL", "secret", "docker_config", "registry auth", "Registry-Zugang",
        '{"auths": {"registry.example.com": {"auth": "<<value>>"}}}',
    ),
    "dlp_de_vat_id": Profile("identifier.de.vat_id", "dlp.de.vat_id", "identifier", "vat_id", "VAT ID", "USt-IdNr."),
    "dlp_de_commercial_register_number": Profile(
        "identifier.de.commercial_register", "dlp.de.commercial_register_number", "identifier", "commercial_register",
        "commercial register number", "Handelsregisternummer",
    ),
    "dlp_de_facility_number_bsnr": Profile(
        "identifier.de.bsnr", "dlp.de.facility_number_bsnr", "identifier", "bsnr", "facility number (BSNR)",
        "Betriebsstättennummer (BSNR)",
    ),
    "dlp_record_case_id": Profile("identifier.record.case", "dlp.record.case_id", "identifier", "case_id", "case ID", "Aktenzeichen"),
    "dlp_record_contract_id": Profile(
        "identifier.record.contract", "dlp.record.contract_id", "identifier", "contract_id", "contract ID", "Vertragsnummer"
    ),
    "dlp_record_claim_id": Profile("identifier.record.claim", "dlp.record.claim_id", "identifier", "claim_id", "claim ID", "Schadennummer"),
    "dlp_record_order_id": Profile("identifier.record.order", "dlp.record.order_id", "identifier", "order_id", "order ID", "Bestellnummer"),
    "dlp_record_invoice_id": Profile(
        "identifier.record.invoice", "dlp.record.invoice_id", "identifier", "invoice_id", "invoice ID", "Rechnungsnummer"
    ),
    "dlp_project_id": Profile("identifier.project", "dlp.project_id", "identifier", "project_id", "project ID", "Projekt-ID"),
    "dlp_organization_id": Profile("identifier.organization", "dlp.organization_id", "identifier", "tenant_id", "tenant ID", "Mandanten-ID"),
    # Baseline entities (GOLD-D2): no ARK rule yet, keyed by their entity id.
    "comm.webhook_url": Profile(
        "comm.webhook_url", "SECRET_TOKEN", "secret", "notify_webhook_url", "chat webhook URL", "Chat-Webhook-URL"
    ),
    "comm.discord.api_credentials": Profile(
        "comm.discord.api_credentials", "API_KEY", "secret", "discord_client_secret", "Discord client secret",
        "Discord-Client-Secret",
    ),
    "comm.telegram.bot_token": Profile(
        "comm.telegram.bot_token", "SECRET_TOKEN", "secret", "telegram_bot_token", "Telegram bot token", "Telegram-Bot-Token"
    ),
    "comm.twilio.api_key": Profile("comm.twilio.api_key", "API_KEY", "secret", "twilio_api_key", "Twilio API key", "Twilio-API-Key"),
    "comm.sendgrid.api_key": Profile(
        "comm.sendgrid.api_key", "API_KEY", "secret", "sendgrid_api_key", "SendGrid API key", "SendGrid-API-Key"
    ),
    "comm.brevo.api_key": Profile("comm.brevo.api_key", "API_KEY", "secret", "brevo_api_key", "Brevo API key", "Brevo-API-Key"),
    "comm.mailgun.key": Profile("comm.mailgun.key", "API_KEY", "secret", "mailgun_api_key", "Mailgun API key", "Mailgun-API-Key"),
    "comm.mailchimp.api_key": Profile(
        "comm.mailchimp.api_key", "API_KEY", "secret", "mailchimp_api_key", "Mailchimp API key", "Mailchimp-API-Key"
    ),
    "comm.messagebird.api_token": Profile(
        "comm.messagebird.api_token", "API_KEY", "secret", "messagebird_api_key", "MessageBird API key", "MessageBird-API-Key"
    ),
    "comm.mattermost.access_token": Profile(
        "comm.mattermost.access_token", "API_KEY", "secret", "mattermost_access_token", "Mattermost access token",
        "Mattermost-Zugriffstoken",
    ),
    "comm.sendbird.access_token": Profile(
        "comm.sendbird.access_token", "API_KEY", "secret", "sendbird_api_token", "Sendbird API token", "Sendbird-API-Token"
    ),
    "comm.gitter.access_token": Profile(
        "comm.gitter.access_token", "API_KEY", "secret", "gitter_token", "Gitter token", "Gitter-Token"
    ),
    "identity.okta.access_token": Profile(
        "identity.okta.access_token", "SECRET_TOKEN", "secret", "okta_api_token", "Okta API token", "Okta-API-Token"
    ),
    "identity.authress.access_key": Profile(
        "identity.authress.access_key", "SECRET_TOKEN", "secret", "authress_access_key", "Authress access key",
        "Authress-Zugriffsschlüssel",
    ),
    "identity.onepassword.secret": Profile(
        "identity.onepassword.secret", "SECRET_TOKEN", "secret", "op_secret", "1Password secret", "1Password-Secret"
    ),
    "commerce.shipping.api_token": Profile(
        "commerce.shipping.api_token", "API_KEY", "secret", "shipping_api_key", "shipping API key", "Versand-API-Schlüssel"
    ),
    # GOLD-D3: devops, ci, vcs and registry entities without an ARK rule.
    "vcs.gitlab.session_cookie": Profile(
        "vcs.gitlab.session_cookie", "CREDENTIAL", "secret", "gitlab_session_cookie", "GitLab session cookie",
        "GitLab-Session-Cookie", {"gitlab_session_cookie": "_gitlab_session=<<value>>"},
    ),
    "ci.droneci.access_token": Profile(
        "ci.droneci.access_token", "SECRET_TOKEN", "secret", "droneci_token", "Drone CI token", "Drone-CI-Token"
    ),
    "registry.clojars.api_token": Profile(
        "registry.clojars.api_token", "SECRET_TOKEN", "secret", "clojars_deploy_token", "Clojars deploy token",
        "Clojars-Deploy-Token",
    ),
    "devops.prefect.api_token": Profile(
        "devops.prefect.api_token", "SECRET_TOKEN", "secret", "prefect_api_key", "Prefect API key", "Prefect-API-Schlüssel"
    ),
    "devops.infracost.api_token": Profile(
        "devops.infracost.api_token", "SECRET_TOKEN", "secret", "infracost_api_key", "Infracost API key",
        "Infracost-API-Schlüssel",
    ),
    "devops.octopus_deploy.api_key": Profile(
        "devops.octopus_deploy.api_key", "SECRET_TOKEN", "secret", "octopus_api_key", "Octopus Deploy API key",
        "Octopus-Deploy-API-Schlüssel",
    ),
    "devops.harness.api_key": Profile(
        "devops.harness.api_key", "SECRET_TOKEN", "secret", "harness_api_key", "Harness API key", "Harness-API-Schlüssel"
    ),
    "devops.snyk.api_token": Profile(
        "devops.snyk.api_token", "SECRET_TOKEN", "secret", "snyk_token", "Snyk API token", "Snyk-API-Token"
    ),
    "devops.sonar.api_token": Profile(
        "devops.sonar.api_token", "SECRET_TOKEN", "secret", "sonar_token", "SonarQube token", "SonarQube-Token"
    ),
    "devops.codecov.access_token": Profile(
        "devops.codecov.access_token", "SECRET_TOKEN", "secret", "codecov_token", "Codecov token", "Codecov-Token"
    ),
    "devops.sourcegraph.access_token": Profile(
        "devops.sourcegraph.access_token", "SECRET_TOKEN", "secret", "src_access_token", "Sourcegraph access token",
        "Sourcegraph-Zugriffstoken",
    ),
    # GOLD-D4: hosting, cloud and data entities without an ARK rule.
    "cloud.gcp.service_account_key": Profile(
        "cloud.gcp.service_account_key", "CLOUD_KEY", "secret", "google_credentials", "GCP service account key",
        "GCP-Dienstkontoschlüssel",
    ),
    "cloud.yandex.credentials": Profile(
        "cloud.yandex.credentials", "CLOUD_KEY", "secret", "yandex_cloud_api_key", "Yandex Cloud API key",
        "Yandex-Cloud-API-Schlüssel",
    ),
    "cloud.scalingo.api_token": Profile(
        "cloud.scalingo.api_token", "CLOUD_KEY", "secret", "scalingo_api_token", "Scalingo API token",
        "Scalingo-API-Token",
    ),
    "hosting.openshift.user_token": Profile(
        "hosting.openshift.user_token", "CLOUD_KEY", "secret", "openshift_token", "OpenShift token", "OpenShift-Token",
    ),
    "hosting.defined_networking.api_token": Profile(
        "hosting.defined_networking.api_token", "CLOUD_KEY", "secret", "dnkey_api_token", "Defined Networking API key",
        "Defined-Networking-API-Schlüssel",
    ),
    "hosting.fastly.api_token": Profile(
        "hosting.fastly.api_token", "CLOUD_KEY", "secret", "fastly_api_token", "Fastly API token", "Fastly-API-Token",
    ),
    "hosting.settlemint.access_token": Profile(
        "hosting.settlemint.access_token", "CLOUD_KEY", "secret", "settlemint_access_token", "SettleMint access token",
        "SettleMint-Zugriffstoken",
    ),
    "data.databricks.api_token": Profile(
        "data.databricks.api_token", "API_KEY", "secret", "databricks_token", "Databricks token", "Databricks-Token",
    ),
    "data.planetscale.secret": Profile(
        "data.planetscale.secret", "API_KEY", "secret", "planetscale_token", "PlanetScale token", "PlanetScale-Token",
    ),
    "data.confluent.secret": Profile(
        "data.confluent.secret", "API_KEY", "secret", "confluent_credentials", "Confluent Cloud API credentials",
        "Confluent-Cloud-API-Zugangsdaten",
    ),
    "data.algolia.api_key": Profile(
        "data.algolia.api_key", "API_KEY", "secret", "algolia_admin_api_key", "Algolia admin API key",
        "Algolia-Admin-API-Schlüssel",
    ),
    "data.clickhouse.api_secret": Profile(
        "data.clickhouse.api_secret", "API_KEY", "secret", "clickhouse_api_secret", "ClickHouse Cloud API secret",
        "ClickHouse-Cloud-API-Secret",
    ),
    "data.cloudant.credentials": Profile(
        "data.cloudant.credentials", "API_KEY", "secret", "cloudant_password", "Cloudant password", "Cloudant-Passwort",
    ),
    # GOLD-D6: credential and key entities without an ARK rule.
    "credential.file.nuget_config": Profile(
        "credential.file.nuget_config", "CREDENTIAL", "secret", "nuget_source_credentials",
        "NuGet.Config credentials", "NuGet.Config-Zugangsdaten",
        {
            "nuget_cleartext_password": '<add key="ClearTextPassword" value="<<value>>" />',
            "nuget_username": '<add key="Username" value="<<value>>" />',
        },
    ),
    "credential.kubernetes_secret": Profile(
        "credential.kubernetes_secret", "CREDENTIAL", "secret", "k8s_secret_manifest", "Kubernetes Secret manifest",
        "Kubernetes-Secret-Manifest",
        {
            "kubernetes_secret_data": (
                "{apiVersion: v1, kind: Secret, metadata: {name: billing-db}, type: Opaque, data: { password: <<value>> }}"
            ),
            "kubernetes_configmap_binary": (
                "{apiVersion: v1, kind: ConfigMap, metadata: {name: billing-ui}, binaryData: { logo.png: <<value>> }}"
            ),
        },
    ),
    "credential.high_entropy_string": Profile(
        "credential.high_entropy_string", "CREDENTIAL", "secret", "app_secret", "application secret", "Anwendungs-Secret"
    ),
    "key.age_secret_key": Profile(
        "key.age_secret_key", "PRIVATE_KEY", "secret", "sops_age_key", "age secret key", "geheimer age-Schlüssel"
    ),
    "key.pkcs12_file": Profile(
        "key.pkcs12_file", "PRIVATE_KEY", "secret", "keystore_p12_base64", "PKCS#12 keystore (base64)",
        "PKCS#12-Keystore (Base64)",
    ),
    # GOLD-D1: saas entities without an ARK rule.
    "saas.asana.client_secret": Profile(
        "saas.asana.client_secret", "API_KEY", "secret", "asana_client_secret", "Asana client secret",
        "Asana-Client-Secret",
    ),
    "saas.hubspot.api_key": Profile(
        "saas.hubspot.api_key", "API_KEY", "secret", "hubspot_api_key", "HubSpot API key", "HubSpot-API-Schlüssel",
    ),
    "saas.zendesk.secret_key": Profile(
        "saas.zendesk.secret_key", "API_KEY", "secret", "zendesk_api_token", "Zendesk API token", "Zendesk-API-Token",
    ),
    "saas.intercom.api_key": Profile(
        "saas.intercom.api_key", "API_KEY", "secret", "intercom_access_token", "Intercom access token",
        "Intercom-Zugriffstoken",
    ),
    "saas.launchdarkly.access_token": Profile(
        "saas.launchdarkly.access_token", "API_KEY", "secret", "launchdarkly_access_token",
        "LaunchDarkly access token", "LaunchDarkly-Zugriffstoken",
    ),
    "saas.typeform.api_token": Profile(
        "saas.typeform.api_token", "API_KEY", "secret", "typeform_api_token", "Typeform personal token",
        "Typeform-Token",
    ),
    "saas.contentful.delivery_token": Profile(
        "saas.contentful.delivery_token", "API_KEY", "secret", "contentful_delivery_token",
        "Contentful delivery token", "Contentful-Delivery-Token",
    ),
    "saas.dropbox.api_token": Profile(
        "saas.dropbox.api_token", "API_KEY", "secret", "dropbox_access_token", "Dropbox access token",
        "Dropbox-Zugriffstoken",
    ),
    "saas.adobe.client_secret": Profile(
        "saas.adobe.client_secret", "API_KEY", "secret", "adobe_client_secret", "Adobe client secret",
        "Adobe-Client-Secret",
    ),
    "saas.facebook.secret": Profile(
        "saas.facebook.secret", "API_KEY", "secret", "facebook_app_secret", "Facebook app secret",
        "Facebook-App-Secret",
    ),
    "saas.twitter.secret": Profile(
        "saas.twitter.secret", "API_KEY", "secret", "twitter_api_secret", "Twitter API secret", "Twitter-API-Secret",
    ),
    "saas.linkedin.client_secret": Profile(
        "saas.linkedin.client_secret", "API_KEY", "secret", "linkedin_client_secret", "LinkedIn client secret",
        "LinkedIn-Client-Secret",
    ),
    "saas.looker.client_secret": Profile(
        "saas.looker.client_secret", "API_KEY", "secret", "looker_client_secret", "Looker client secret",
        "Looker-Client-Secret",
    ),
    "saas.twitch.api_token": Profile(
        "saas.twitch.api_token", "API_KEY", "secret", "twitch_oauth_token", "Twitch OAuth token", "Twitch-OAuth-Token",
    ),
    "saas.etsy.access_token": Profile(
        "saas.etsy.access_token", "API_KEY", "secret", "etsy_api_key", "Etsy API keystring", "Etsy-API-Schlüssel",
    ),
    "saas.freshbooks.access_token": Profile(
        "saas.freshbooks.access_token", "API_KEY", "secret", "freshbooks_access_token", "FreshBooks access token",
        "FreshBooks-Zugriffstoken",
    ),
    "saas.squarespace.access_token": Profile(
        "saas.squarespace.access_token", "API_KEY", "secret", "squarespace_api_key", "Squarespace API key",
        "Squarespace-API-Schlüssel",
    ),
    "saas.misc.api_token": Profile(
        "saas.misc.api_token", "API_KEY", "secret", "partner_api_token", "partner API token", "Partner-API-Token",
    ),
    "saas.sidekiq.credentials": Profile(
        "saas.sidekiq.credentials", "CREDENTIAL", "secret", "sidekiq_bundle_credentials",
        "Sidekiq Enterprise gem credentials", "Sidekiq-Enterprise-Gem-Zugangsdaten",
        {
            "sidekiq_gems_credentials": "BUNDLE_ENTERPRISE__CONTRIBSYS__COM=<<value>>",
            "sidekiq_gems_url_credentials": "https://<<value>>@enterprise.contribsys.com/",
        },
    ),
    # GOLD-D5: payment, observability and llm entities without an ARK rule.
    "llm.privateai.api_key": Profile(
        "llm.privateai.api_key", "API_KEY", "secret", "private_ai_api_key", "Private AI API key",
        "Private-AI-API-Schlüssel",
    ),
    "observability.sumologic.access_token": Profile(
        "observability.sumologic.access_token", "API_KEY", "secret", "sumologic_access_key", "Sumo Logic access key",
        "Sumo-Logic-Zugriffsschlüssel",
    ),
    "payment.square.access_token": Profile(
        "payment.square.access_token", "PAYMENT_KEY", "secret", "square_access_token", "Square access token",
        "Square-Zugriffstoken",
    ),
    "payment.shopify.token": Profile(
        "payment.shopify.token", "PAYMENT_KEY", "secret", "shopify_access_token", "Shopify access token",
        "Shopify-Zugriffstoken",
    ),
    "payment.coinbase.access_token": Profile(
        "payment.coinbase.access_token", "PAYMENT_KEY", "secret", "coinbase_access_token", "Coinbase access token",
        "Coinbase-Zugriffstoken",
    ),
    "payment.plaid.secret": Profile(
        "payment.plaid.secret", "PAYMENT_KEY", "secret", "plaid_secret", "Plaid secret", "Plaid-Secret",
    ),
    "payment.gocardless.api_token": Profile(
        "payment.gocardless.api_token", "PAYMENT_KEY", "secret", "gocardless_access_token",
        "GoCardless access token", "GoCardless-Zugriffstoken",
    ),
    "payment.flutterwave.secret": Profile(
        "payment.flutterwave.secret", "PAYMENT_KEY", "secret", "flutterwave_secret_key", "Flutterwave secret key",
        "Flutterwave-Secret-Key",
    ),
    "payment.finicity.secret": Profile(
        "payment.finicity.secret", "PAYMENT_KEY", "secret", "finicity_app_key", "Finicity app key",
        "Finicity-App-Schlüssel",
    ),
    "payment.crypto_exchange.secret": Profile(
        "payment.crypto_exchange.secret", "PAYMENT_KEY", "secret", "kraken_private_key", "exchange API secret",
        "Börsen-API-Secret",
        {
            "kucoin_access_key": "KUCOIN_API_KEY=<<value>>",
            "kucoin_secret_key": "KUCOIN_API_SECRET=<<value>>",
            "bittrex_access_key": "BITTREX_API_KEY=<<value>>",
            "bittrex_secret_key": "BITTREX_API_SECRET=<<value>>",
        },
    ),
    "payment.freemius.secret_key": Profile(
        "payment.freemius.secret_key", "PAYMENT_KEY", "secret", "freemius_secret_key", "Freemius secret key",
        "Freemius-Secret-Key", "'secret_key' => '<<value>>'",
    ),
}


# Placeholder values for the "placeholder" hard negative; key markers are resolved.
PLACEHOLDERS = {
    "en": (
        "<your-<<key-kebab>>>",
        "YOUR_<<KEY>>_HERE",
        "changeme",
        "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
        "REPLACE_ME",
        "TODO",
        "********",
    ),
    "de": (
        "<dein-<<key-kebab>>>",
        "HIER_<<KEY>>_EINTRAGEN",
        "BITTE_AENDERN",
        "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
        "<wird-nachgereicht>",
        "********",
    ),
}

# Key and labels (en, de) of the "lookalike" hard negative: a neutral identifier field.
LOOKALIKE_KEY = ("correlation_id", "correlation ID", "Korrelations-ID")

# Fill words for the "doc_example" and "test_key" hard negatives: the first word whose
# characters all lie in a segment's alphabet is repeated over the segment.
FILL_WORDS = {
    "doc_example": ("EXAMPLEKEY", "examplekey", "EXAMPLE", "example", "deadbeef", "DEADBEEF", "0123456789"),
    "test_key": ("TESTKEY", "testkey", "TEST", "test", "1234567890"),
}
