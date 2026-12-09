//! Accesso diretto (raw) ai dispositivi a blocchi, con I/O allineato a 4 KiB
//! (compatibile con dischi a settori da 512 e 4096 byte).

use anyhow::{bail, Result};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};

pub const ALIGN: u64 = 4096;

pub struct RawDevice {
    file: File,
    #[cfg(windows)]
    locked: bool,
}

/// Percorso effettivo da aprire per un target.
fn os_path(path: &str) -> String {
    #[cfg(target_os = "macos")]
    {
        // Il dispositivo a caratteri /dev/rdiskN è molto più veloce di /dev/diskN.
        if let Some(rest) = path.strip_prefix("/dev/disk") {
            return format!("/dev/rdisk{rest}");
        }
    }
    #[cfg(windows)]
    {
        if let Some(rest) = path.strip_prefix("\\Device\\") {
            return format!("\\\\.\\GLOBALROOT\\Device\\{rest}");
        }
    }
    path.to_string()
}

/// Verifica, senza modificare nulla, che il dispositivo si possa aprire: va chiamata prima di
/// smontare o cancellare, così un permesso mancante non lascia l'unità smontata per niente.
pub fn check_access(path: &str) -> Result<()> {
    RawDevice::open(path, false).map(|_| ())
}

impl RawDevice {
    pub fn open(path: &str, write: bool) -> Result<Self> {
        let p = os_path(path);
        let mut opts = OpenOptions::new();
        opts.read(true).write(write);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};
            opts.share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE);
        }
        let file = match opts.open(&p) {
            Ok(f) => f,
            // macOS: accesso ai dischi negato dalla protezione della privacy (TCC), anche a root.
            #[cfg(target_os = "macos")]
            Err(e) if e.raw_os_error() == Some(libc::EPERM) => bail!(m!("err.macos_disk_access", p)),
            Err(e) => return Err(anyhow::Error::new(e).context(m!("err.open_device", p))),
        };
        #[allow(unused_mut)]
        let mut dev = RawDevice {
            file,
            #[cfg(windows)]
            locked: false,
        };
        #[cfg(windows)]
        if write {
            dev.lock_and_dismount()?;
        }
        Ok(dev)
    }

    /// Windows: blocca il volume e smonta l'eventuale file system, così che
    /// le scritture raw siano consentite e coerenti.
    #[cfg(windows)]
    fn lock_and_dismount(&mut self) -> Result<()> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::System::Ioctl::{FSCTL_DISMOUNT_VOLUME, FSCTL_LOCK_VOLUME};
        use windows_sys::Win32::System::IO::DeviceIoControl;
        let h = self.file.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE;
        let mut ret = 0u32;
        let mut ok = false;
        for _ in 0..20 {
            let r = unsafe {
                DeviceIoControl(h, FSCTL_LOCK_VOLUME, std::ptr::null(), 0, std::ptr::null_mut(), 0, &mut ret, std::ptr::null_mut())
            };
            if r != 0 {
                ok = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(250));
        }
        if !ok {
            bail!(m!("err.lock_volume_busy"));
        }
        self.locked = true;
        unsafe {
            DeviceIoControl(h, FSCTL_DISMOUNT_VOLUME, std::ptr::null(), 0, std::ptr::null_mut(), 0, &mut ret, std::ptr::null_mut());
        }
        Ok(())
    }

    pub fn read_exact_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<()> {
        if offset % 512 != 0 || buf.len() % 512 != 0 {
            bail!("I/O non allineato");
        }
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.read_exact(buf)?;
        Ok(())
    }

    pub fn write_all_at(&mut self, offset: u64, buf: &[u8]) -> Result<()> {
        if offset % 512 != 0 || buf.len() % 512 != 0 {
            bail!("I/O non allineato");
        }
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.write_all(buf)?;
        Ok(())
    }

    /// Legge `len` byte da un offset qualsiasi (lettura allineata internamente).
    pub fn read_region(&mut self, offset: u64, len: usize) -> Result<Vec<u8>> {
        let start = offset / ALIGN * ALIGN;
        let end = (offset + len as u64).div_ceil(ALIGN) * ALIGN;
        let mut buf = vec![0u8; (end - start) as usize];
        self.read_exact_at(start, &mut buf)?;
        let s = (offset - start) as usize;
        Ok(buf[s..s + len].to_vec())
    }

    /// Scrive `data` a un offset qualsiasi con lettura-modifica-scrittura allineata.
    pub fn write_region(&mut self, offset: u64, data: &[u8]) -> Result<()> {
        let start = offset / ALIGN * ALIGN;
        let end = (offset + data.len() as u64).div_ceil(ALIGN) * ALIGN;
        let mut buf = vec![0u8; (end - start) as usize];
        self.read_exact_at(start, &mut buf)?;
        let s = (offset - start) as usize;
        buf[s..s + data.len()].copy_from_slice(data);
        self.write_all_at(start, &buf)
    }

    pub fn sync(&mut self) -> Result<()> {
        self.file.flush()?;
        // Su alcuni dispositivi raw sync_all non è supportato: non è un errore fatale.
        let _ = self.file.sync_all();
        Ok(())
    }
}

#[cfg(windows)]
impl Drop for RawDevice {
    fn drop(&mut self) {
        if self.locked {
            use std::os::windows::io::AsRawHandle;
            use windows_sys::Win32::System::Ioctl::FSCTL_UNLOCK_VOLUME;
            use windows_sys::Win32::System::IO::DeviceIoControl;
            let h = self.file.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE;
            let mut ret = 0u32;
            unsafe {
                DeviceIoControl(h, FSCTL_UNLOCK_VOLUME, std::ptr::null(), 0, std::ptr::null_mut(), 0, &mut ret, std::ptr::null_mut());
            }
        }
    }
}
