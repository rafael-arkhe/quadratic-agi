//! Política canônica de egress HTTP fail-closed e resolvedor DNS seguro.
//!
//! Fornece [`EgressPolicy`], [`SafeEgressResolver`] e [`hardened_http_client_builder`]
//! para clientes HTTP críticos (`HttpKmsSigner`, `JulesClient`), garantindo:
//! - desativação de proxies de ambiente (`.no_proxy()`);
//! - bloqueio de redirecionamentos HTTP (`reqwest::redirect::Policy::none()`);
//! - timeouts explícitos de conexão e requisição;
//! - validação fail-closed em tempo de resolução DNS (`reqwest::dns::Resolve`) contra
//!   SSRF e DNS rebinding (metadados em nuvem, link-local, RFC1918, CGNAT, ULA,
//!   unspecified, multicast/reservados e loopback conforme política).

use crate::pqc::{build_pqc_tls_client_config, TlsPqcProfile};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::redirect::Policy as RedirectPolicy;
use reqwest::ClientBuilder;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;

/// Erros fail-closed emitidos pela validação de egress e resolução DNS.
#[derive(Debug, Error)]
pub enum EgressError {
    /// Host explicitamente proibido pela política (vazio, metadados ou IP proibido).
    #[error("host de egress proibido pela política fail-closed: '{host}'")]
    ForbiddenHost { host: String },

    /// Endereço IP resolvido pertence a uma faixa proibida (RFC1918, link-local, CGNAT, ULA, etc.).
    #[error("endereço IP proibido resolvido para '{host}': {ip}")]
    ForbiddenIp { host: String, ip: IpAddr },

    /// O resolvedor DNS não retornou nenhum endereço para o host.
    #[error("resolução DNS retornou lista vazia para '{host}'")]
    EmptyResolution { host: String },

    /// Falha na resolução DNS subjacente.
    #[error("falha na resolução DNS para '{host}': {reason}")]
    DnsLookupFailed { host: String, reason: String },
}

/// Política canônica de egress HTTP para validação de hosts e endereços IP resolvidos.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EgressPolicy {
    allow_loopback: bool,
}

impl EgressPolicy {
    /// Política estrita: rejeita loopback, RFC1918, CGNAT, link-local, ULA,
    /// unspecified, multicast/reservados e hosts de metadados em nuvem.
    pub const fn strict() -> Self {
        Self {
            allow_loopback: false,
        }
    }

    /// Política que permite loopback (`127.0.0.0/8`, `::1`, `localhost`) além de endereços
    /// públicos roteáveis, mantendo bloqueio estrito para RFC1918, CGNAT, link-local,
    /// ULA, unspecified, multicast/reservados e metadados em nuvem.
    pub const fn allow_loopback() -> Self {
        Self {
            allow_loopback: true,
        }
    }

    /// Indica se esta política permite endereços de loopback.
    pub const fn allows_loopback(self) -> bool {
        self.allow_loopback
    }

    /// Valida um endereço IPv4 em `O(1)` tempo e `O(1)` espaço por operações de octetos/bits.
    #[inline]
    pub const fn is_forbidden_ipv4(self, ip: Ipv4Addr) -> bool {
        let [a, b, _, _] = ip.octets();
        // 0.0.0.0/8 (unspecified / "this network", RFC 1122)
        if a == 0 {
            return true;
        }
        // 127.0.0.0/8 (loopback)
        if a == 127 {
            return !self.allow_loopback;
        }
        // RFC 1918: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
        if a == 10 || (a == 172 && (b & 0xf0) == 16) || (a == 192 && b == 168) {
            return true;
        }
        // CGNAT (RFC 6598): 100.64.0.0/10 (inclui metadados Alibaba 100.100.100.200)
        if a == 100 && (b & 0b1100_0000) == 64 {
            return true;
        }
        // Link-local (RFC 3927): 169.254.0.0/16 (inclui IMDS 169.254.169.254)
        if a == 169 && b == 254 {
            return true;
        }
        // Benchmarking (RFC 2544): 198.18.0.0/15
        if a == 198 && (b & 0xfe) == 18 {
            return true;
        }
        // Multicast (224.0.0.0/4) e reservados/broadcast (240.0.0.0/4)
        a >= 224
    }

    /// Valida um endereço IPv6 (incluindo IPv4-mapped `::ffff:0:0/96` e NAT64 `64:ff9b::/96`)
    /// em `O(1)` tempo e `O(1)` espaço por operações bit-a-bit.
    #[inline]
    pub const fn is_forbidden_ipv6(self, ip: Ipv6Addr) -> bool {
        let segs = ip.segments();

        // IPv4-mapped (::ffff:0:0/96): delega para a política IPv4.
        if segs[0] == 0
            && segs[1] == 0
            && segs[2] == 0
            && segs[3] == 0
            && segs[4] == 0
            && segs[5] == 0xffff
        {
            let v4 = Ipv4Addr::new(
                (segs[6] >> 8) as u8,
                (segs[6] & 0xff) as u8,
                (segs[7] >> 8) as u8,
                (segs[7] & 0xff) as u8,
            );
            return self.is_forbidden_ipv4(v4);
        }

        // Prefixo ::/96: inclui unspecified (::), loopback (::1) e IPv4-compatible depreciado.
        if segs[0] == 0
            && segs[1] == 0
            && segs[2] == 0
            && segs[3] == 0
            && segs[4] == 0
            && segs[5] == 0
        {
            if segs[6] == 0 && segs[7] == 1 {
                return !self.allow_loopback;
            }
            return true;
        }

        // NAT64 well-known prefix (64:ff9b::/96): valida IPv4 embutido nos últimos 32 bits.
        if segs[0] == 0x0064
            && segs[1] == 0xff9b
            && segs[2] == 0
            && segs[3] == 0
            && segs[4] == 0
            && segs[5] == 0
        {
            let v4 = Ipv4Addr::new(
                (segs[6] >> 8) as u8,
                (segs[6] & 0xff) as u8,
                (segs[7] >> 8) as u8,
                (segs[7] & 0xff) as u8,
            );
            return self.is_forbidden_ipv4(v4);
        }

        // Link-local (fe80::/10) e site-local depreciado (fec0::/10)
        if (segs[0] & 0xffc0) == 0xfe80 || (segs[0] & 0xffc0) == 0xfec0 {
            return true;
        }

        // ULA (Unique Local Address, RFC 4193 fc00::/7 — inclui AWS IPv6 IMDS fd00:ec2::254)
        if (segs[0] & 0xfe00) == 0xfc00 {
            return true;
        }

        // Multicast (ff00::/8)
        (segs[0] & 0xff00) == 0xff00
    }

    /// Valida um endereço [`IpAddr`] em `O(1)` tempo e `O(1)` espaço.
    #[inline]
    pub const fn is_forbidden_ip(self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => self.is_forbidden_ipv4(v4),
            IpAddr::V6(v6) => self.is_forbidden_ipv6(v6),
        }
    }

    /// Valida um host textual (IP literal com ou sem colchetes ou nome DNS).
    pub fn is_forbidden_host(self, host: &str) -> bool {
        let unbracketed = host
            .trim()
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or_else(|| host.trim());
        if let Ok(ip) = unbracketed.parse::<IpAddr>() {
            return self.is_forbidden_ip(ip);
        }

        let normalized = unbracketed.trim_end_matches('.').to_ascii_lowercase();
        if normalized.is_empty() {
            return true;
        }

        if matches!(
            normalized.as_str(),
            "metadata.google.internal"
                | "metadata.goog"
                | "metadata"
                | "metadata.azure.com"
                | "instance-data"
                | "instance-data.ec2.internal"
        ) {
            return true;
        }

        if !self.allow_loopback && (normalized == "localhost" || normalized.ends_with(".localhost"))
        {
            return true;
        }

        false
    }

    /// Valida todos os `K` endereços retornados pelo DNS em `O(K)` tempo e `O(1)` espaço extra,
    /// falhando imediatamente no primeiro endereço proibido (fail-closed, sem filtragem parcial).
    pub fn validate_resolved_addrs(
        self,
        host: &str,
        addrs: &[SocketAddr],
    ) -> Result<(), EgressError> {
        if addrs.is_empty() {
            return Err(EgressError::EmptyResolution {
                host: host.to_owned(),
            });
        }
        for addr in addrs {
            if self.is_forbidden_ip(addr.ip()) {
                return Err(EgressError::ForbiddenIp {
                    host: host.to_owned(),
                    ip: addr.ip(),
                });
            }
        }
        Ok(())
    }
}

/// Resolvedor DNS endurecido que aplica [`EgressPolicy`] em tempo de resolução
/// (`reqwest::dns::Resolve`), bloqueando ataques de DNS rebinding fail-closed.
pub struct SafeEgressResolver {
    policy: EgressPolicy,
    inner: Option<Arc<dyn Resolve>>,
}

impl fmt::Debug for SafeEgressResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SafeEgressResolver")
            .field("policy", &self.policy)
            .field("has_custom_inner", &self.inner.is_some())
            .finish()
    }
}

impl SafeEgressResolver {
    /// Cria um resolvedor DNS seguro usando a resolução de sistema (`tokio::net::lookup_host`).
    pub const fn new(policy: EgressPolicy) -> Self {
        Self {
            policy,
            inner: None,
        }
    }

    /// Cria um resolvedor DNS seguro envolvendo um resolvedor interno (útil para testes
    /// determinísticos de DNS rebinding sem dependência de DNS externo).
    pub fn with_inner(policy: EgressPolicy, inner: Arc<dyn Resolve>) -> Self {
        Self {
            policy,
            inner: Some(inner),
        }
    }

    /// Retorna a política de egress configurada neste resolvedor.
    pub const fn policy(&self) -> EgressPolicy {
        self.policy
    }

    /// Resolve um host via `tokio::net::lookup_host` e valida todos os endereços
    /// contra [`EgressPolicy`] de forma fail-closed.
    pub async fn resolve_host(&self, host: &str) -> Result<Vec<SocketAddr>, EgressError> {
        if self.policy.is_forbidden_host(host) {
            return Err(EgressError::ForbiddenHost {
                host: host.to_owned(),
            });
        }

        let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, 0))
            .await
            .map_err(|e| EgressError::DnsLookupFailed {
                host: host.to_owned(),
                reason: e.to_string(),
            })?
            .collect();

        self.policy.validate_resolved_addrs(host, &addrs)?;
        Ok(addrs)
    }
}

impl Resolve for SafeEgressResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let policy = self.policy;
        let inner = self.inner.clone();
        Box::pin(async move {
            let host = name.as_str().to_owned();
            if policy.is_forbidden_host(&host) {
                return Err(Box::new(EgressError::ForbiddenHost { host })
                    as Box<dyn std::error::Error + Send + Sync>);
            }

            let addrs: Vec<SocketAddr> = match inner {
                Some(resolver) => resolver.resolve(name).await?.collect(),
                None => tokio::net::lookup_host((host.as_str(), 0))
                    .await
                    .map_err(|e| {
                        Box::new(EgressError::DnsLookupFailed {
                            host: host.clone(),
                            reason: e.to_string(),
                        }) as Box<dyn std::error::Error + Send + Sync>
                    })?
                    .collect(),
            };

            policy
                .validate_resolved_addrs(&host, &addrs)
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?;

            let iter: Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

/// Constrói um [`reqwest::ClientBuilder`] endurecido com:
/// - `.no_proxy()` (ignora `HTTP_PROXY`, `HTTPS_PROXY` e `ALL_PROXY`);
/// - `.redirect(Policy::none())` (impede vazamento de credenciais em 301/302/307/308);
/// - timeouts explícitos de conexão e requisição;
/// - [`SafeEgressResolver`] aplicando `policy` em tempo de resolução DNS.
pub fn hardened_http_client_builder(
    policy: EgressPolicy,
    connect_timeout: Duration,
    request_timeout: Duration,
) -> ClientBuilder {
    hardened_http_client_builder_with_resolver(
        Arc::new(SafeEgressResolver::new(policy)),
        connect_timeout,
        request_timeout,
    )
}

/// Variante de [`hardened_http_client_builder`] que permite selecionar explicitamente
/// o perfil TLS pós-quântico ([`TlsPqcProfile`], ex.: `HybridX25519MlKem768` ou
/// `PqcStrictX25519MlKem768Only`).
pub fn hardened_http_client_builder_with_tls_profile(
    policy: EgressPolicy,
    connect_timeout: Duration,
    request_timeout: Duration,
    tls_profile: TlsPqcProfile,
) -> ClientBuilder {
    hardened_http_client_builder_with_resolver_and_tls_profile(
        Arc::new(SafeEgressResolver::new(policy)),
        connect_timeout,
        request_timeout,
        tls_profile,
    )
}

/// Variante de [`hardened_http_client_builder`] que aceita um [`SafeEgressResolver`]
/// explícito (por exemplo, construído via [`SafeEgressResolver::with_inner`]),
/// configurando TLS 1.3 com KEM híbrido pós-quântico `X25519MLKEM768`.
pub fn hardened_http_client_builder_with_resolver(
    resolver: Arc<SafeEgressResolver>,
    connect_timeout: Duration,
    request_timeout: Duration,
) -> ClientBuilder {
    hardened_http_client_builder_with_resolver_and_tls_profile(
        resolver,
        connect_timeout,
        request_timeout,
        TlsPqcProfile::HybridX25519MlKem768,
    )
}

/// Variante completa de [`hardened_http_client_builder`] com [`SafeEgressResolver`]
/// e [`TlsPqcProfile`] explícitos.
pub fn hardened_http_client_builder_with_resolver_and_tls_profile(
    resolver: Arc<SafeEgressResolver>,
    connect_timeout: Duration,
    request_timeout: Duration,
    tls_profile: TlsPqcProfile,
) -> ClientBuilder {
    let tls_config = build_pqc_tls_client_config(tls_profile, None, None)
        .expect("configuração TLS 1.3 PQC padrão com webpki-roots deve ser válida");
    reqwest::Client::builder()
        .use_preconfigured_tls(tls_config)
        .no_proxy()
        .redirect(RedirectPolicy::none())
        .connect_timeout(connect_timeout)
        .timeout(request_timeout)
        .dns_resolver(resolver)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    struct StaticResolver {
        addrs: Vec<SocketAddr>,
    }

    impl Resolve for StaticResolver {
        fn resolve(&self, _name: Name) -> Resolving {
            let addrs = self.addrs.clone();
            Box::pin(async move {
                let iter: Addrs = Box::new(addrs.into_iter());
                Ok(iter)
            })
        }
    }

    #[test]
    fn policy_classifies_ipv4_ipv6_mapped_cgnat_ula_and_public_in_o1() {
        let strict = EgressPolicy::strict();
        let loopback_ok = EgressPolicy::allow_loopback();

        for forbidden in [
            "0.0.0.0",
            "0.1.2.3",
            "10.0.0.1",
            "10.255.255.254",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.0.1",
            "192.168.255.254",
            "100.64.0.1",
            "100.100.100.200",
            "100.127.255.254",
            "169.254.169.254",
            "169.254.0.1",
            "198.18.0.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "fe80::1",
            "fec0::1",
            "fc00::1",
            "fd00::1",
            "fd00:ec2::254",
            "ff02::1",
            "::ffff:10.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:100.64.0.1",
            "::ffff:192.168.1.1",
            "::ffff:0.0.0.0",
            "64:ff9b::10.0.0.1",
            "64:ff9b::169.254.169.254",
        ] {
            let ip: IpAddr = forbidden.parse().unwrap();
            assert!(
                strict.is_forbidden_ip(ip),
                "política estrita deveria rejeitar {forbidden}"
            );
            assert!(
                loopback_ok.is_forbidden_ip(ip),
                "política allow_loopback também deve rejeitar {forbidden}"
            );
        }

        // Loopback: rejeitado em strict, permitido em allow_loopback.
        for loopback in ["127.0.0.1", "127.0.0.2", "::1", "::ffff:127.0.0.1"] {
            let ip: IpAddr = loopback.parse().unwrap();
            assert!(
                strict.is_forbidden_ip(ip),
                "política estrita deve rejeitar loopback {loopback}"
            );
            assert!(
                !loopback_ok.is_forbidden_ip(ip),
                "política allow_loopback deve permitir loopback {loopback}"
            );
        }

        // Endereços públicos roteáveis: permitidos em ambas as políticas.
        for public in [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "100.63.255.255",
            "100.128.0.1",
            "172.15.255.255",
            "172.32.0.1",
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
            "::ffff:93.184.216.34",
        ] {
            let ip: IpAddr = public.parse().unwrap();
            assert!(
                !strict.is_forbidden_ip(ip),
                "política estrita deveria permitir IP público {public}"
            );
            assert!(
                !loopback_ok.is_forbidden_ip(ip),
                "política allow_loopback deveria permitir IP público {public}"
            );
        }
    }

    #[test]
    fn policy_rejects_metadata_and_empty_hosts() {
        let strict = EgressPolicy::strict();
        for host in [
            "",
            "   ",
            "metadata.google.internal",
            "METADATA.GOOGLE.INTERNAL.",
            "metadata.goog",
            "metadata",
            "metadata.azure.com",
            "instance-data",
            "instance-data.ec2.internal",
            "localhost",
            "api.localhost",
            "[fe80::1]",
            "[fd00:ec2::254]",
            "[::ffff:169.254.169.254]",
            "169.254.169.254",
            "10.0.0.1",
        ] {
            assert!(
                strict.is_forbidden_host(host),
                "host '{host}' deveria ser rejeitado pela política estrita"
            );
        }

        assert!(!strict.is_forbidden_host("jules.googleapis.com"));
        assert!(!strict.is_forbidden_host("kms.internal"));
        assert!(!EgressPolicy::allow_loopback().is_forbidden_host("localhost"));
        assert!(!EgressPolicy::allow_loopback().is_forbidden_host("127.0.0.1"));
        assert!(!EgressPolicy::allow_loopback().is_forbidden_host("[::1]"));
    }

    #[tokio::test]
    async fn dns_rebinding_mixed_public_and_metadata_or_rfc1918_fails_closed() {
        // Caso 1: lista mista com IP público + IMDS 169.254.169.254 -> rejeita tudo fail-closed.
        let mixed_imds = SafeEgressResolver::with_inner(
            EgressPolicy::strict(),
            Arc::new(StaticResolver {
                addrs: vec![
                    SocketAddr::from(([93, 184, 216, 34], 443)),
                    SocketAddr::from(([169, 254, 169, 254], 443)),
                ],
            }),
        );
        let name = Name::from_str("rebind-imds.example").unwrap();
        let err = match mixed_imds.resolve(name).await {
            Ok(_) => panic!("lista mista com 169.254.169.254 deve falhar fechado"),
            Err(err) => err,
        };
        assert!(
            err.to_string().contains("169.254.169.254"),
            "erro deveria identificar IP proibido 169.254.169.254, obtido: {err}"
        );

        // Caso 2: lista mista com IP público + RFC1918 10.0.0.1 -> rejeita tudo fail-closed.
        let mixed_rfc1918 = SafeEgressResolver::with_inner(
            EgressPolicy::strict(),
            Arc::new(StaticResolver {
                addrs: vec![
                    SocketAddr::from(([1, 1, 1, 1], 443)),
                    SocketAddr::from(([10, 0, 0, 1], 443)),
                ],
            }),
        );
        let name = Name::from_str("rebind-rfc1918.example").unwrap();
        let err = match mixed_rfc1918.resolve(name).await {
            Ok(_) => panic!("lista mista com 10.0.0.1 deve falhar fechado"),
            Err(err) => err,
        };
        assert!(
            err.to_string().contains("10.0.0.1"),
            "erro deveria identificar IP proibido 10.0.0.1, obtido: {err}"
        );

        // Caso 3: lista vazia -> rejeita fail-closed.
        let empty = SafeEgressResolver::with_inner(
            EgressPolicy::strict(),
            Arc::new(StaticResolver { addrs: vec![] }),
        );
        let name = Name::from_str("empty.example").unwrap();
        let err = match empty.resolve(name).await {
            Ok(_) => panic!("resolução DNS vazia deve falhar fechado"),
            Err(err) => err,
        };
        assert!(
            err.to_string().contains("vazia"),
            "erro inesperado para lista vazia: {err}"
        );

        // Caso 4: lista apenas com IPs públicos -> aceita todos os registros.
        let public_only = SafeEgressResolver::with_inner(
            EgressPolicy::strict(),
            Arc::new(StaticResolver {
                addrs: vec![
                    SocketAddr::from(([93, 184, 216, 34], 443)),
                    SocketAddr::from(([1, 1, 1, 1], 443)),
                ],
            }),
        );
        let name = Name::from_str("public.example").unwrap();
        let resolved: Vec<SocketAddr> = public_only.resolve(name).await.unwrap().collect();
        assert_eq!(resolved.len(), 2);
        assert_eq!(
            resolved[0].ip(),
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))
        );
        assert_eq!(resolved[1].ip(), IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
    }
}
