//! Slot Kripta: area di 1024 byte memorizzata all'offset 512 del dispositivo,
//! all'interno della zona riservata del header VeraCrypt (byte 512..65535),
//! che VeraCrypt non legge né modifica dopo la creazione del volume.
//!
//! | offset rel. | dim. | contenuto                                                |
//! |-------------|------|----------------------------------------------------------|
//! | 0           | 8    | magic "KRIPTA\0\x01"                                     |
//! | 8           | 16   | ID volume (UUID)                                         |
//! | 24          | 8    | data creazione (unix, LE)                                |
//! | 32          | 4    | iterazioni PBKDF2 per la chiave di ripristino (LE)       |
//! | 36          | 1    | 1 = parametri del volume presenti (Kripta 2.0, fase 4)   |
//! | 37          | 1    | algoritmo VeraCrypt (`cipher::Algorithm::id`)            |
//! | 38          | 4    | PIM (LE, 0 = predefinito)                                |
//! | 42          | 1    | 1 = serve un keyfile                                     |
//! | 43          | 1    | profilo Kripta (`profile::Profile::id`)                  |
//! | 44          | 468  | riservato (zero)                                         |
//! | 512         | 512  | copia del header del volume cifrata con la chiave di     |
//! |             |      | ripristino (stesso formato VeraCrypt, salt indipendente) |
//!
//! Lo slot permette a Kripta di: (1) riconoscere un'unità Kripta senza conoscere
//! la password, (2) reimpostare la password usando la chiave di ripristino
//! custodita dall'Help Desk. La chiave di ripristino non è mai memorizzata
//! sul dispositivo: senza di essa la copia del header è inutilizzabile.

use crate::cipher::Algorithm;
use crate::profile::{Params, Profile};
use crate::vcheader::{VolumeHeader, HEADER_SIZE};
use uuid::Uuid;

pub const SLOT_OFFSET: u64 = 512;
pub const SLOT_SIZE: usize = 1024;
pub const MAGIC: &[u8; 8] = b"KRIPTA\x00\x01";
/// La chiave di ripristino ha ~159 bit di entropia: bastano meno iterazioni
/// di una password umana, mantenendo lo sblocco rapido.
pub const RECOVERY_ITERATIONS: u32 = 200_000;

#[derive(Clone)]
pub struct Slot {
    pub volume_id: Uuid,
    pub created_unix: u64,
    pub recovery_iterations: u32,
    pub recovery_header: [u8; HEADER_SIZE],
    /// Parametri del header VeraCrypt (Standard per gli slot creati prima della fase 4).
    pub params: Params,
    pub profile: Profile,
}

impl std::fmt::Debug for Slot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Slot")
            .field("volume_id", &self.volume_id)
            .field("created_unix", &self.created_unix)
            .finish_non_exhaustive()
    }
}

impl Slot {
    pub fn to_bytes(&self) -> [u8; SLOT_SIZE] {
        let mut b = [0u8; SLOT_SIZE];
        b[0..8].copy_from_slice(MAGIC);
        b[8..24].copy_from_slice(self.volume_id.as_bytes());
        b[24..32].copy_from_slice(&self.created_unix.to_le_bytes());
        b[32..36].copy_from_slice(&self.recovery_iterations.to_le_bytes());
        b[36] = 1;
        b[37] = self.params.algorithm.id();
        b[38..42].copy_from_slice(&self.params.pim.to_le_bytes());
        b[42] = self.params.keyfile as u8;
        b[43] = self.profile.id();
        b[512..1024].copy_from_slice(&self.recovery_header);
        b
    }

    pub fn parse(b: &[u8]) -> Option<Self> {
        if b.len() < SLOT_SIZE || &b[0..8] != MAGIC {
            return None;
        }
        let mut recovery_header = [0u8; HEADER_SIZE];
        recovery_header.copy_from_slice(&b[512..1024]);
        let (params, profile) = if b[36] == 1 {
            (
                Params {
                    algorithm: Algorithm::from_id(b[37])?,
                    pim: u32::from_le_bytes(b[38..42].try_into().ok()?),
                    keyfile: b[42] == 1,
                },
                Profile::from_id(b[43])?,
            )
        } else {
            (Params::STANDARD, Profile::Standard)
        };
        Some(Slot {
            params,
            profile,
            volume_id: Uuid::from_slice(&b[8..24]).ok()?,
            created_unix: u64::from_le_bytes(b[24..32].try_into().ok()?),
            recovery_iterations: u32::from_le_bytes(b[32..36].try_into().ok()?),
            recovery_header,
        })
    }

    /// Decifra la copia di ripristino del header.
    pub fn open_with_recovery_key(&self, key: &crate::RecoveryKey) -> Option<VolumeHeader> {
        VolumeHeader::decrypt(&self.recovery_header, key.as_secret_bytes(), self.recovery_iterations)
    }
}
