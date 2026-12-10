//! Tipo della partizione di un volume Kripta nella tabella delle partizioni (GPT o MBR).
//!
//! Le partizioni cifrate erano marcate come normali partizioni dati di Windows: un computer senza
//! Kripta trovava un file system illeggibile e **proponeva di formattarle**. Con un tipo che nessun
//! sistema monta da solo la partizione resta invisibile in Esplora file e nel Finder (VeraCrypt e
//! Kripta la aprono come prima: il tipo non conta per la cifratura).
//!
//! Si cambia solo il tipo della voce che inizia al settore indicato: posizione, dimensione e
//! contenuto della partizione non vengono toccati. In GPT si aggiornano tabella principale e di
//! riserva con i relativi CRC32.

use std::io;

/// Tipo GPT dei volumi Kripta (GUID proprio di Kripta).
pub const KRIPTA_GPT_TYPE: &str = "8C80F805-93E0-43E7-B8DF-E2E3B8C1BB5F";
/// Tipo MBR dei volumi Kripta: 0xDA «dati senza file system».
pub const KRIPTA_MBR_TYPE: u8 = 0xDA;

/// Accesso al disco intero per byte (le implementazioni curano l'allineamento ai settori).
pub trait DiskIo {
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> io::Result<()>;
    fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PartType {
    Gpt([u8; 16]),
    Mbr(u8),
}

impl PartType {
    pub fn is_kripta(&self) -> bool {
        match self {
            PartType::Gpt(g) => *g == kripta_gpt_bytes(),
            PartType::Mbr(t) => *t == KRIPTA_MBR_TYPE,
        }
    }
    /// Testo leggibile: GUID per GPT, esadecimale per MBR.
    pub fn describe(&self) -> String {
        match self {
            PartType::Gpt(g) => uuid::Uuid::from_bytes_le(*g).hyphenated().to_string().to_uppercase(),
            PartType::Mbr(t) => format!("0x{t:02X}"),
        }
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PtError {
    #[error("tabella delle partizioni non riconosciuta")]
    NoTable,
    #[error("partizione non trovata nella tabella")]
    NotFound,
    #[error("tabella GPT non valida")]
    BadGpt,
    #[error("errore di lettura/scrittura: {0}")]
    Io(String),
}

impl From<io::Error> for PtError {
    fn from(e: io::Error) -> Self {
        PtError::Io(e.to_string())
    }
}

fn kripta_gpt_bytes() -> [u8; 16] {
    uuid::Uuid::parse_str(KRIPTA_GPT_TYPE).unwrap().to_bytes_le()
}

fn u32le(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}
fn u64le(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

struct Gpt {
    header: Vec<u8>,
    header_lba: u64,
    entries: Vec<u8>,
    entries_lba: u64,
    entry_size: usize,
    count: usize,
}

fn read_gpt(d: &mut dyn DiskIo, ss: u64, lba: u64) -> Result<Gpt, PtError> {
    let mut header = vec![0u8; ss as usize];
    d.read_at(lba * ss, &mut header)?;
    if &header[0..8] != b"EFI PART" {
        return Err(PtError::BadGpt);
    }
    let hsize = u32le(&header, 12) as usize;
    if !(92..=ss as usize).contains(&hsize) || u64le(&header, 24) != lba {
        return Err(PtError::BadGpt);
    }
    let mut h = header[..hsize].to_vec();
    h[16..20].fill(0);
    if crc32fast::hash(&h) != u32le(&header, 16) {
        return Err(PtError::BadGpt);
    }
    let entries_lba = u64le(&header, 72);
    let count = u32le(&header, 80) as usize;
    let entry_size = u32le(&header, 84) as usize;
    if !(128..=4096).contains(&entry_size) || entry_size % 8 != 0 || count == 0 || count > 4096 {
        return Err(PtError::BadGpt);
    }
    let len = count * entry_size;
    let mut entries = vec![0u8; len.div_ceil(ss as usize) * ss as usize];
    d.read_at(entries_lba * ss, &mut entries)?;
    if crc32fast::hash(&entries[..len]) != u32le(&header, 88) {
        return Err(PtError::BadGpt);
    }
    Ok(Gpt { header, header_lba: lba, entries, entries_lba, entry_size, count })
}

impl Gpt {
    fn find(&self, start_lba: u64) -> Option<usize> {
        (0..self.count).find(|&i| {
            let e = &self.entries[i * self.entry_size..];
            e[0..16] != [0u8; 16] && u64le(e, 32) == start_lba
        })
    }
    fn type_of(&self, i: usize) -> [u8; 16] {
        self.entries[i * self.entry_size..i * self.entry_size + 16].try_into().unwrap()
    }
    fn set_type(&mut self, i: usize, t: &[u8; 16]) {
        self.entries[i * self.entry_size..i * self.entry_size + 16].copy_from_slice(t);
        let len = self.count * self.entry_size;
        let crc = crc32fast::hash(&self.entries[..len]);
        self.header[88..92].copy_from_slice(&crc.to_le_bytes());
        let hsize = u32le(&self.header, 12) as usize;
        self.header[16..20].fill(0);
        let hcrc = crc32fast::hash(&self.header[..hsize]);
        self.header[16..20].copy_from_slice(&hcrc.to_le_bytes());
    }
    fn write(&self, d: &mut dyn DiskIo, ss: u64) -> Result<(), PtError> {
        d.write_at(self.entries_lba * ss, &self.entries)?;
        d.write_at(self.header_lba * ss, &self.header)?;
        Ok(())
    }
}

fn read_mbr(d: &mut dyn DiskIo) -> Result<[u8; 512], PtError> {
    let mut mbr = [0u8; 512];
    d.read_at(0, &mut mbr)?;
    if mbr[510] != 0x55 || mbr[511] != 0xAA {
        return Err(PtError::NoTable);
    }
    Ok(mbr)
}

fn is_gpt(mbr: &[u8; 512]) -> bool {
    (0..4).any(|i| mbr[446 + i * 16 + 4] == 0xEE)
}

/// Voce MBR primaria che inizia al settore `start_lba` (le partizioni logiche non sono gestite).
fn mbr_find(mbr: &[u8; 512], start_lba: u64) -> Option<usize> {
    (0..4).find(|&i| {
        let e = &mbr[446 + i * 16..446 + i * 16 + 16];
        e[4] != 0 && u32le(e, 8) as u64 == start_lba
    })
}

/// Tipo attuale della partizione che inizia al settore `start_lba` (settori da `ss` byte).
pub fn type_at(d: &mut dyn DiskIo, ss: u64, start_lba: u64) -> Result<PartType, PtError> {
    let mbr = read_mbr(d)?;
    if is_gpt(&mbr) {
        let g = read_gpt(d, ss, 1)?;
        let i = g.find(start_lba).ok_or(PtError::NotFound)?;
        return Ok(PartType::Gpt(g.type_of(i)));
    }
    let i = mbr_find(&mbr, start_lba).ok_or(PtError::NotFound)?;
    Ok(PartType::Mbr(mbr[446 + i * 16 + 4]))
}

/// Marca come volume Kripta la partizione che inizia al settore `start_lba`.
/// Restituisce il tipo precedente se è stato cambiato, `None` se era già quello di Kripta.
pub fn set_kripta_type(d: &mut dyn DiskIo, ss: u64, start_lba: u64) -> Result<Option<PartType>, PtError> {
    let mut mbr = read_mbr(d)?;
    if is_gpt(&mbr) {
        let mut primary = read_gpt(d, ss, 1)?;
        let i = primary.find(start_lba).ok_or(PtError::NotFound)?;
        let old = PartType::Gpt(primary.type_of(i));
        if old.is_kripta() {
            return Ok(None);
        }
        let t = kripta_gpt_bytes();
        // Tabella di riserva: aggiornata solo se valida (altrimenti la ricostruiscono gli strumenti
        // del sistema dalla principale).
        let backup_lba = u64le(&primary.header, 32);
        let mut backup = read_gpt(d, ss, backup_lba).ok().filter(|b| b.find(start_lba) == Some(i));
        primary.set_type(i, &t);
        primary.write(d, ss)?;
        if let Some(b) = backup.as_mut() {
            b.set_type(i, &t);
            b.write(d, ss)?;
        }
        return Ok(Some(old));
    }
    let i = mbr_find(&mbr, start_lba).ok_or(PtError::NotFound)?;
    let o = 446 + i * 16 + 4;
    let old = PartType::Mbr(mbr[o]);
    if old.is_kripta() {
        return Ok(None);
    }
    mbr[o] = KRIPTA_MBR_TYPE;
    d.write_at(0, &mbr)?;
    Ok(Some(old))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Mem(Vec<u8>);
    impl DiskIo for Mem {
        fn read_at(&mut self, o: u64, b: &mut [u8]) -> io::Result<()> {
            let o = o as usize;
            b.copy_from_slice(&self.0[o..o + b.len()]);
            Ok(())
        }
        fn write_at(&mut self, o: u64, b: &[u8]) -> io::Result<()> {
            let o = o as usize;
            self.0[o..o + b.len()].copy_from_slice(b);
            Ok(())
        }
    }

    const BASIC: &str = "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7";

    /// Disco GPT con due partizioni (dati di Windows) che iniziano a 2048 e 4096.
    fn gpt_disk(ss: u64) -> Mem {
        let sectors = 8192u64;
        let mut d = Mem(vec![0u8; (sectors * ss) as usize]);
        // MBR protettivo
        d.0[446 + 4] = 0xEE;
        d.0[510] = 0x55;
        d.0[511] = 0xAA;
        let count = 128usize;
        let esize = 128usize;
        let mut entries = vec![0u8; count * esize];
        let t = uuid::Uuid::parse_str(BASIC).unwrap().to_bytes_le();
        for (i, (s, e)) in [(2048u64, 4095u64), (4096, 8000)].iter().enumerate() {
            let x = &mut entries[i * esize..];
            x[0..16].copy_from_slice(&t);
            x[16..32].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
            x[32..40].copy_from_slice(&s.to_le_bytes());
            x[40..48].copy_from_slice(&e.to_le_bytes());
        }
        let ecrc = crc32fast::hash(&entries);
        let entries_sectors = (count * esize) as u64 / ss;
        let last = sectors - 1;
        for (my, alt, elba) in [(1u64, last, 2u64), (last, 1, last - entries_sectors)] {
            let mut h = vec![0u8; 92];
            h[0..8].copy_from_slice(b"EFI PART");
            h[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
            h[12..16].copy_from_slice(&92u32.to_le_bytes());
            h[24..32].copy_from_slice(&my.to_le_bytes());
            h[32..40].copy_from_slice(&alt.to_le_bytes());
            h[72..80].copy_from_slice(&elba.to_le_bytes());
            h[80..84].copy_from_slice(&(count as u32).to_le_bytes());
            h[84..88].copy_from_slice(&(esize as u32).to_le_bytes());
            h[88..92].copy_from_slice(&ecrc.to_le_bytes());
            let c = crc32fast::hash(&h);
            h[16..20].copy_from_slice(&c.to_le_bytes());
            d.write_at(my * ss, &h).unwrap();
            d.write_at(elba * ss, &entries).unwrap();
        }
        d
    }

    #[test]
    fn gpt_retag_keeps_tables_valid() {
        for ss in [512u64, 4096] {
            let mut d = gpt_disk(ss);
            let before = d.0.clone();
            assert_eq!(type_at(&mut d, ss, 4096).unwrap().describe(), BASIC);
            let old = set_kripta_type(&mut d, ss, 4096).unwrap();
            assert_eq!(old.unwrap().describe(), BASIC);
            assert!(type_at(&mut d, ss, 4096).unwrap().is_kripta());
            assert_eq!(type_at(&mut d, ss, 2048).unwrap().describe(), BASIC, "l'altra partizione non cambia");
            // Entrambe le tabelle restano valide (CRC) e marcate.
            let last = 8191;
            let b = read_gpt(&mut d, ss, last).unwrap();
            assert_eq!(PartType::Gpt(b.type_of(b.find(4096).unwrap())).describe(), KRIPTA_GPT_TYPE);
            // Seconda volta: niente da fare.
            assert_eq!(set_kripta_type(&mut d, ss, 4096).unwrap(), None);
            // Cambiano solo i settori delle tabelle GPT (principale e di riserva).
            let changed: Vec<usize> = (0..d.0.len() / ss as usize)
                .filter(|&s| d.0[s * ss as usize..(s + 1) * ss as usize] != before[s * ss as usize..(s + 1) * ss as usize])
                .collect();
            assert!(changed.iter().all(|&s| s <= 2 + (128 * 128 / ss as usize) || s >= 8191 - (128 * 128 / ss as usize)), "{changed:?}");
            assert_eq!(set_kripta_type(&mut d, ss, 1234), Err(PtError::NotFound));
        }
    }

    #[test]
    fn gpt_corrupt_is_refused() {
        let mut d = gpt_disk(512);
        d.0[512 + 40] ^= 1; // first_usable_lba: CRC dell'header non più valido
        assert_eq!(set_kripta_type(&mut d, 512, 4096), Err(PtError::BadGpt));
    }

    #[test]
    fn mbr_retag() {
        let mut d = Mem(vec![0u8; 1 << 20]);
        d.0[510] = 0x55;
        d.0[511] = 0xAA;
        for (i, (t, s)) in [(0x0Cu8, 2048u32), (0x07, 4096)].iter().enumerate() {
            let e = 446 + i * 16;
            d.0[e + 4] = *t;
            d.0[e + 8..e + 12].copy_from_slice(&s.to_le_bytes());
            d.0[e + 12..e + 16].copy_from_slice(&1000u32.to_le_bytes());
        }
        assert_eq!(set_kripta_type(&mut d, 512, 4096).unwrap(), Some(PartType::Mbr(0x07)));
        assert_eq!(type_at(&mut d, 512, 4096).unwrap(), PartType::Mbr(KRIPTA_MBR_TYPE));
        assert_eq!(type_at(&mut d, 512, 2048).unwrap(), PartType::Mbr(0x0C));
        assert_eq!(set_kripta_type(&mut d, 512, 4096).unwrap(), None);
        let mut blank = Mem(vec![0u8; 4096]);
        assert_eq!(set_kripta_type(&mut blank, 512, 0), Err(PtError::NoTable));
    }
}

/// Prova su un'immagine disco reale: `KRIPTA_PT_IMAGE=file.img KRIPTA_PT_START=lba cargo test -p kripta-core -- --ignored ptable_image`.
#[cfg(test)]
mod image_test {
    use super::*;
    struct F(std::fs::File);
    impl DiskIo for F {
        fn read_at(&mut self, o: u64, b: &mut [u8]) -> io::Result<()> {
            use std::os::unix::fs::FileExt;
            self.0.read_exact_at(b, o)
        }
        fn write_at(&mut self, o: u64, b: &[u8]) -> io::Result<()> {
            use std::os::unix::fs::FileExt;
            self.0.write_all_at(b, o)
        }
    }
    #[test]
    #[ignore]
    #[cfg(unix)]
    fn ptable_image() {
        let p = std::env::var("KRIPTA_PT_IMAGE").unwrap();
        let start: u64 = std::env::var("KRIPTA_PT_START").unwrap().parse().unwrap();
        let mut f = F(std::fs::OpenOptions::new().read(true).write(true).open(p).unwrap());
        println!("prima: {}", type_at(&mut f, 512, start).unwrap().describe());
        println!("cambio: {:?}", set_kripta_type(&mut f, 512, start).unwrap());
        println!("dopo: {}", type_at(&mut f, 512, start).unwrap().describe());
    }
}
