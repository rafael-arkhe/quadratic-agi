use arkhe_zkvm_guest::{execute_guest_request, GuestRequest};
use std::io::{self, Read, Write};

fn main() {
    let mut stdin_bytes = Vec::new();
    if let Err(err) = io::stdin().read_to_end(&mut stdin_bytes) {
        eprintln!("Erro ao ler entrada do guest zkVM: {err}");
        std::process::exit(1);
    }

    let request: GuestRequest = match ciborium::from_reader(stdin_bytes.as_slice()) {
        Ok(req) => req,
        Err(err) => {
            eprintln!("Erro ao decodificar requisição CBOR do guest zkVM: {err}");
            std::process::exit(2);
        }
    };

    match execute_guest_request(&request) {
        Ok(public_values_abi) => {
            if let Err(err) = io::stdout().write_all(&public_values_abi) {
                eprintln!("Erro ao gravar valores públicos ABI do guest zkVM: {err}");
                std::process::exit(3);
            }
        }
        Err(err) => {
            eprintln!("Falha na verificação criptográfica do guest zkVM: {err}");
            std::process::exit(4);
        }
    }
}
