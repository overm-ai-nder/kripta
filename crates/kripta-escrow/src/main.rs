//! Kripta Server senza interfaccia grafica (stesso codice dell'app Kripta nel ruolo Server).
//! Vedi `kripta-escrow` senza argomenti per l'elenco dei comandi.

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Err(e) = kripta_escrow::run_cli(args, &[]) {
        eprintln!("Errore: {e:#}");
        std::process::exit(1);
    }
}
