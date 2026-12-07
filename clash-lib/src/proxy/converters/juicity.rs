use crate::{
    config::internal::proxy::OutboundJuicity,
    proxy::juicity::{
        Handler, HandlerOptions,
        codec::decode_pinned_hash,
        outbound::{CongestionControl, UdpRelayMode},
    },
};

impl TryFrom<OutboundJuicity> for Handler {
    type Error = crate::Error;

    fn try_from(value: OutboundJuicity) -> Result<Self, Self::Error> {
        (&value).try_into()
    }
}

impl TryFrom<&OutboundJuicity> for Handler {
    type Error = crate::Error;

    fn try_from(s: &OutboundJuicity) -> Result<Self, Self::Error> {
        let pinned = match &s.pinned_certchain_sha256 {
            Some(v) => Some(decode_pinned_hash(v).ok_or_else(|| {
                crate::Error::InvalidConfig(format!(
                    "invalid pinned-certchain-sha256: {v}"
                ))
            })?),
            None => None,
        };
        Handler::new(HandlerOptions {
            name: s.common_opts.name.to_owned(),
            server: s.common_opts.server.to_owned(),
            port: s.common_opts.port,
            uuid: s.uuid,
            password: s.password.clone(),
            ip: s.ip.clone(),
            sni: s.sni.clone(),
            alpn: s.alpn.clone().unwrap_or_else(|| vec!["h3".to_string()]),
            skip_cert_verify: s.allow_insecure.unwrap_or(false),
            pinned_certchain_sha256: pinned,
            congestion_control: s
                .congestion_control
                .clone()
                .map(|v| CongestionControl::from(v.as_str()))
                .unwrap_or_default(),
            udp_relay_mode: s
                .udp_relay_mode
                .clone()
                .map(|v| UdpRelayMode::from(v.as_str()))
                .unwrap_or_default(),
            tls_cert: s.tls_cert.clone(),
            tls_key: s.tls_key.clone(),
        })
        .map_err(crate::Error::from)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::internal::{listener::InboundOpts, proxy::OutboundProxyProtocol},
        proxy::{OutboundHandler, OutboundType},
    };

    const UUID: &str = "00000000-0000-0000-0000-000000000001";

    #[test]
    fn outbound_yaml_parses() {
        crate::setup_default_crypto_provider();
        let yaml = format!(
            r#"
type: juicity
name: juicity-test
server: example.com
port: 443
uuid: {UUID}
password: secret
sni: example.com
congestion-control: cubic
udp-relay-mode: native
"#
        );
        let proto: OutboundProxyProtocol = serde_yaml::from_str(&yaml).unwrap();
        let OutboundProxyProtocol::Juicity(cfg) = proto else {
            panic!("wrong variant");
        };
        assert_eq!(cfg.common_opts.name, "juicity-test");
        assert_eq!(cfg.uuid.to_string(), UUID);
        assert_eq!(cfg.password, "secret");
        assert_eq!(cfg.congestion_control.as_deref(), Some("cubic"));
        assert_eq!(cfg.udp_relay_mode.as_deref(), Some("native"));

        let handler: Handler = (&cfg).try_into().unwrap();
        assert_eq!(handler.name(), "juicity-test");
        assert!(matches!(handler.proto(), OutboundType::Juicity));
    }

    #[test]
    fn outbound_yaml_defaults() {
        crate::setup_default_crypto_provider();
        let yaml = format!(
            r#"
type: juicity
name: juicity-min
server: 127.0.0.1
port: 23182
uuid: {UUID}
password: secret
"#
        );
        let proto: OutboundProxyProtocol = serde_yaml::from_str(&yaml).unwrap();
        let OutboundProxyProtocol::Juicity(cfg) = proto else {
            panic!("wrong variant");
        };
        let handler: Handler = (&cfg).try_into().unwrap();
        assert_eq!(handler.name(), "juicity-min");
        // Defaults (bbr / stream) must not error at construction time.
    }

    #[test]
    fn outbound_bad_pinned_hash_rejected() {
        crate::setup_default_crypto_provider();
        let yaml = format!(
            r#"
type: juicity
name: juicity-bad
server: 127.0.0.1
port: 23182
uuid: {UUID}
password: secret
pinned-certchain-sha256: not-a-hash!!!
"#
        );
        let proto: OutboundProxyProtocol = serde_yaml::from_str(&yaml).unwrap();
        let OutboundProxyProtocol::Juicity(cfg) = proto else {
            panic!("wrong variant");
        };
        let res: Result<Handler, _> = (&cfg).try_into();
        assert!(res.is_err());
    }

    #[test]
    fn inbound_yaml_parses_users() {
        let yaml = format!(
            r#"
type: juicity
name: juicity-in
listen: 127.0.0.1
port: 23182
users:
  - name: {UUID}
    password: secret
"#
        );
        let opts: InboundOpts = serde_yaml::from_str(&yaml).unwrap();
        let InboundOpts::Juicity {
            users, password, ..
        } = opts
        else {
            panic!("wrong variant");
        };
        assert!(password.is_empty());
        assert_eq!(users.len(), 1);
        assert_eq!(users[0].name, UUID);
        assert_eq!(users[0].password, "secret");

        // The user map keys on the UUID string.
        let map = crate::proxy::juicity::inbound::build_user_map(&users, &password);
        assert_eq!(map.get(UUID).map(String::as_str), Some("secret"));
    }

    #[test]
    fn inbound_user_map_single_user_shorthand() {
        let map = crate::proxy::juicity::inbound::build_user_map(
            &[],
            &format!("{UUID}:secret"),
        );
        assert_eq!(map.get(UUID).map(String::as_str), Some("secret"));
        // Malformed shorthand authenticates nobody.
        assert!(
            crate::proxy::juicity::inbound::build_user_map(&[], "not-a-uuid:secret")
                .is_empty()
        );
    }
}
