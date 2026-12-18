//! Escaneo por línea de comandos (sin privilegios):
//!   cargo run -p securiza-core --example scan            # resumen
//!   cargo run -p securiza-core --example scan -- --upnp  # incluye el router
//!   cargo run -p securiza-core --example scan -- --threats  # cruza con listas de reputación
//!   cargo run -p securiza-core --example scan -- --malware  # hashes en MalwareBazaar
//!       (clave en la variable de entorno SECURIZA_ABUSECH_KEY)
//!   cargo run -p securiza-core --example scan -- --json  # instantánea completa en JSON

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let upnp = args.iter().any(|a| a == "--upnp").then(securiza_core::upnp::scan);
    let threats = args.iter().any(|a| a == "--threats").then(|| {
        let dir = std::env::temp_dir().join("securiza-threats");
        let db = securiza_core::threatintel::load(Some(&dir), false, true);
        for f in db.status().feeds {
            println!("Lista {}: {} rangos, actualizada {:?}, error {:?}", f.name, f.entries, f.updated_at, f.error);
        }
        db
    });
    let mut snap = securiza_core::snapshot(upnp.as_ref(), threats.as_ref(), &[]);
    if args.iter().any(|a| a == "--malware") {
        let key = std::env::var("SECURIZA_ABUSECH_KEY").expect("falta SECURIZA_ABUSECH_KEY");
        let paths = securiza_core::program_paths(&snap.ports, &snap.connections);
        let dir = std::env::temp_dir().join("securiza-threats");
        let verdicts = securiza_core::malwarehash::check_programs(&key, &paths, Some(&dir), false);
        for v in &verdicts {
            println!("MalwareBazaar {:?} {} {:?} {:?}", v.status, v.name, v.signature, v.error);
        }
        snap = securiza_core::snapshot(upnp.as_ref(), threats.as_ref(), &verdicts);
    }
    if args.iter().any(|a| a == "--json") {
        println!("{}", serde_json::to_string_pretty(&snap).unwrap());
        return;
    }
    let a = &snap.assessment;
    println!("Puntuación: {} ({})  modo firewall: {}", a.score, a.grade, snap.firewall.mode);
    println!("Puertos: {} en escucha, {} expuestos, {} de alto riesgo, {} bloqueados", a.listening, a.exposed, a.high_risk, a.blocked);
    for p in snap.firewall.profiles.iter() {
        println!("  perfil {:8} activo={} habilitado={} entrante={} saliente={} permitirReglas={}",
            p.name, p.active, p.enabled, p.default_inbound, p.default_outbound, p.allow_inbound_rules);
    }
    println!("Hallazgos:");
    for f in &a.findings {
        println!("  [{:?}] -{} {} {}", f.risk, f.penalty, f.code, serde_json::Value::Object(f.params.clone()));
    }
    println!("Puertos expuestos (no efímeros):");
    for p in snap.ports.iter().filter(|p| p.exposure != securiza_core::Exposure::Local && !p.ephemeral) {
        let procs: Vec<_> = p.processes.iter().map(|x| x.name.as_str()).collect();
        println!("  {:3} {:5} {:?} {:?} {:?} {}", p.protocol.as_str(), p.port, p.risk, p.exposure, p.service, procs.join(","));
    }
    if let Some(u) = &upnp {
        println!("UPnP: router={:?} ip pública={:?} reenvíos={} error={:?}", u.gateway, u.external_ip, u.mappings.len(), u.error);
        for m in &u.mappings {
            println!("  {} {} -> {}:{} '{}' esteEquipo={}", m.protocol.as_str(), m.external_port, m.internal_client, m.internal_port, m.description, m.to_this_host);
        }
    }
    println!("Conexiones: {} ({} con IPs públicas)", snap.connections.len(), snap.connections.iter().filter(|c| c.remote_public).count());
    for c in snap.connections.iter().filter(|c| !c.threat.is_empty()) {
        println!("  ¡AMENAZA! {}:{} {:?} listas={:?}", c.remote_address, c.remote_port, c.process.as_ref().map(|p| &p.name), c.threat);
    }
}
