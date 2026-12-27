"""Names each well-known tool goes by in security databases.

`cpe` is NVD's vendor:product id. `products` are the names vendors use themselves in
CVE records. `packages` are GitHub advisory names. Anything not listed here still
works: it is looked up by the name you type.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Watch:
    """What to look for, for one tool."""
    key: str
    cpes: tuple[str, ...] = ()
    products: frozenset[str] = field(default_factory=frozenset)
    packages: tuple[str, ...] = ()
    keyword: str = ""
    vendors: frozenset[str] = frozenset()    # every product of these vendors is part of the tool
    reporters: tuple[str, ...] = ()          # who assigns the tool's CVEs, as NVD's sourceIdentifier
    downstream: tuple[str, ...] = ()         # repackaged versions, whose numbers can't be compared
    known: bool = False


def norm(s: str | None) -> str:
    return re.sub(r"[^a-z0-9+#]+", " ", (s or "").lower()).strip()


# name: (other names people type, cpe ids, product names in CVE records, github packages, search word)
_TOOLS: dict[str, tuple[list[str], list[str], list[str], list[str], str]] = {
    "Python": (["cpython", "python3"], ["python:python"], ["cpython", "python"], [], "cpython"),
    "Grafana": (["grafana oss", "grafana enterprise"], ["grafana:grafana"],
                ["grafana", "grafana oss", "grafana enterprise"], ["go:github.com/grafana/grafana"], "grafana"),
    "Prometheus": ([], ["prometheus:prometheus"], ["prometheus"], ["go:github.com/prometheus/prometheus"], "prometheus"),
    "Alertmanager": ([], ["prometheus:alertmanager"], ["alertmanager"], ["go:github.com/prometheus/alertmanager"], "alertmanager"),
    "Loki": (["grafana loki"], ["grafana:loki"], ["loki", "grafana loki"], ["go:github.com/grafana/loki"], "loki"),
    "Nginx": (["nginx open source"], ["f5:nginx", "nginx:nginx", "f5:nginx_open_source"],
              ["nginx", "nginx open source"], [], "nginx"),
    "Apache HTTP Server": (["apache", "httpd", "apache2"], ["apache:http_server"], ["apache http server"], [], "apache http server"),
    "Apache Tomcat": (["tomcat"], ["apache:tomcat"], ["apache tomcat"],
                      ["maven:org.apache.tomcat.embed:tomcat-embed-core"], "tomcat"),
    "Apache Kafka": (["kafka"], ["apache:kafka"], ["apache kafka", "apache kafka broker"], [], "kafka"),
    "Apache Airflow": (["airflow"], ["apache:airflow"], ["apache airflow"], ["pip:apache-airflow"], "airflow"),
    "PostgreSQL": (["postgres"], ["postgresql:postgresql"], ["postgresql"], [], "postgresql"),
    "MySQL": (["mysql server"], ["oracle:mysql_server", "oracle:mysql"], ["mysql server"], [], "mysql server"),
    "MariaDB": ([], ["mariadb:mariadb"], ["mariadb", "mariadb server"], [], "mariadb"),
    "Redis": ([], ["redis:redis"], ["redis"], [], "redis"),
    "MongoDB": (["mongodb server", "mongo"], ["mongodb:mongodb"], ["mongodb server", "mongodb"], [], "mongodb"),
    "Elasticsearch": ([], ["elastic:elasticsearch"], ["elasticsearch"], [], "elasticsearch"),
    "Kibana": ([], ["elastic:kibana"], ["kibana"], [], "kibana"),
    "RabbitMQ": ([], ["broadcom:rabbitmq_server", "vmware:rabbitmq"], ["rabbitmq", "rabbitmq server"], [], "rabbitmq"),
    "Docker": (["docker engine", "moby"], ["docker:docker", "docker:engine", "mobyproject:moby"],
               ["moby", "docker engine", "docker"], ["go:github.com/docker/docker", "go:github.com/moby/moby"], "moby"),
    "containerd": ([], ["linuxfoundation:containerd"], ["containerd"], ["go:github.com/containerd/containerd"], "containerd"),
    "Kubernetes": (["k8s"], ["kubernetes:kubernetes"],
                   ["kubernetes", "kubelet", "kubectl", "kube apiserver", "kube controller manager", "kube scheduler", "kube proxy"], ["go:k8s.io/kubernetes"], "kubernetes"),
    "Helm": ([], ["helm:helm"], ["helm"], ["go:helm.sh/helm/v3"], "helm"),
    "Argo CD": (["argocd"], ["argoproj:argo_cd"], ["argo cd"], ["go:github.com/argoproj/argo-cd/v2",
                "go:github.com/argoproj/argo-cd/v3"], "argo cd"),
    "Harbor": ([], ["linuxfoundation:harbor"], ["harbor"], ["go:github.com/goharbor/harbor"], "harbor"),
    "Terraform": ([], ["hashicorp:terraform"], ["terraform"], ["go:github.com/hashicorp/terraform"], "terraform"),
    "HashiCorp Vault": (["vault"], ["hashicorp:vault"], ["vault", "vault enterprise"], ["go:github.com/hashicorp/vault"], "vault"),
    "Ansible": (["ansible core"], ["redhat:ansible", "redhat:ansible_core"], ["ansible", "ansible core"],
                ["pip:ansible-core"], "ansible"),
    "Node.js": (["node", "nodejs"], ["nodejs:node.js"], ["node", "node js"], [], "node.js"),
    "Go": (["golang"], ["golang:go"], ["go", "go standard library"], ["go:stdlib"], "go toolchain"),
    "Java (Oracle JDK)": (["java", "jdk", "oracle jdk"], ["oracle:jdk", "oracle:jre"],
                          ["oracle java se", "java se jdk and jre"], [], "oracle java se"),
    "PHP": ([], ["php:php"], ["php"], [], "php group"),
    "Django": ([], ["djangoproject:django"], ["django"], ["pip:django"], "django"),
    "WordPress": ([], ["wordpress:wordpress"], ["wordpress"], [], "wordpress core"),
    "Jenkins": ([], ["jenkins:jenkins"], ["jenkins"], ["maven:org.jenkins-ci.main:jenkins-core"], "jenkins"),
    "GitLab": ([], ["gitlab:gitlab"], ["gitlab"], [], "gitlab"),
    "OpenSSL": ([], ["openssl:openssl"], ["openssl", "openssl library"], [], "openssl"),
    "OpenSSH": (["sshd"], ["openbsd:openssh"], ["openssh"], [], "openssh"),
    "HAProxy": ([], ["haproxy:haproxy"], ["haproxy"], [], "haproxy"),
    "Traefik": ([], ["traefik:traefik"], ["traefik"], ["go:github.com/traefik/traefik/v2",
                "go:github.com/traefik/traefik/v3"], "traefik"),
    "Envoy": ([], ["envoyproxy:envoy"], ["envoy"], [], "envoy"),
    "Keycloak": ([], ["redhat:keycloak"], ["keycloak", "keycloak services", "keycloak operator"], ["maven:org.keycloak:keycloak-services"], "keycloak"),
    "Linux kernel": (["linux"], ["o:linux:linux_kernel"], ["linux", "linux kernel"], [], "linux kernel"),
}

# Some projects' CVE texts rarely name the tool ("The tarfile module..."), so a search
# finds nothing until NVD links them to a product. Asking for everything the project itself
# reported does. Listed where a search was seen to miss CVEs.
_REPORTERS = {
    "Go": ("security@golang.org",),
    "Python": ("cna@python.org",),
    "PHP": ("security@php.net",),
    "Grafana": ("security@grafana.com",),
    "Docker": ("security@docker.com",),
    "Kubernetes": ("jordan@liggitt.net",),
    "OpenSSL": ("openssl-security@openssl.org",),
    "MongoDB": ("cna@mongodb.com",),
}
# Go names the package, such as net/http, as the product.
_VENDORS = {"Go": frozenset({"go standard library", "go toolchain"})}
_DOWNSTREAM = {"Keycloak": ("red hat build of keycloak",)}

_BY_NAME = {norm(n): name for name, row in _TOOLS.items() for n in [name, *row[0]]}
NAMES = sorted(_TOOLS, key=str.lower)

CPE_ID = re.compile(r"(?:[aoh]:)?[a-z0-9._\-+*~!\\]+:[a-z0-9._\-+~!\\]+")


def watch_for(name: str, cpe: str = "") -> Watch:
    """`cpe` is an optional vendor:product id the user pinned."""
    known = _BY_NAME.get(norm(name))
    if known and not cpe:
        _, cpes, products, packages, word = _TOOLS[known]
        return Watch(norm(known), tuple(cpes), frozenset(products), tuple(packages), word, _VENDORS.get(known, frozenset()),
                     _REPORTERS.get(known, ()), _DOWNSTREAM.get(known, ()), known=True)
    if cpe:
        return Watch(f"{norm(name)}|{cpe}", (cpe,), frozenset({norm(name), norm(cpe.split(":")[-1])}), (), name.strip())
    guess = re.sub(r"[^a-z0-9.+\-]+", "_", name.strip().lower()).strip("_")
    return Watch(norm(name), (f"*:{guess}",) if guess else (), frozenset({norm(name)}), (), name.strip())
