//! Parsing, formatage, validation et génération d'adresses MAC.

use std::fmt;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub struct Mac(pub [u8; 6]);

impl Mac {
    /// Accepte "AA-BB-CC-DD-EE-FF", "AA:BB:...", "AABB.CCDD.EEFF" ou "AABBCCDDEEFF".
    pub fn parse(s: &str) -> Result<Mac, String> {
        let hex: String = s
            .chars()
            .filter(|c| !matches!(c, '-' | ':' | '.' | ' '))
            .collect();
        if hex.len() != 12 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err("une adresse MAC doit contenir exactement 12 chiffres hexadécimaux".into());
        }
        let mut b = [0u8; 6];
        for (i, byte) in b.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap();
        }
        Ok(Mac(b))
    }

    /// Format attendu par la valeur de registre `NetworkAddress` (12 hex, sans séparateur).
    pub fn to_registry(self) -> String {
        self.0.iter().map(|b| format!("{b:02X}")).collect()
    }

    pub fn is_multicast(self) -> bool {
        self.0[0] & 0x01 != 0
    }

    pub fn is_locally_administered(self) -> bool {
        self.0[0] & 0x02 != 0
    }

    pub fn is_zero(self) -> bool {
        self.0 == [0; 6]
    }

    /// Vérifie qu'une adresse peut être affectée à une carte.
    /// Renvoie Err si elle est invalide, Ok(Some(avertissement)) si elle est acceptable mais risquée.
    pub fn validate_for_assignment(self) -> Result<Option<&'static str>, &'static str> {
        if self.is_zero() || self.0 == [0xFF; 6] {
            return Err("adresse nulle ou de diffusion interdite");
        }
        if self.is_multicast() {
            return Err("le bit multicast (bit 0 du 1er octet) doit être à 0");
        }
        if !self.is_locally_administered() {
            return Ok(Some(
                "bit « administrée localement » absent : la plupart des cartes Wi-Fi refuseront cette adresse \
                 (2e caractère attendu : 2, 6, A ou E)",
            ));
        }
        Ok(None)
    }

    /// Génère une adresse aléatoire unicast.
    /// `keep_oui` conserve les 3 premiers octets (fabricant) de `base`.
    /// `local` force le bit « administrée localement » (requis par les cartes Wi-Fi).
    pub fn random(base: Option<Mac>, keep_oui: bool, local: bool) -> Mac {
        let mut b = [0u8; 6];
        platform::random_bytes(&mut b);
        match (keep_oui, base) {
            // Conserver le préfixe fabricant : les 3 octets d'OUI sont gardés
            // EXACTEMENT (y compris le 1er). On ne force donc pas le bit « local »,
            // qui modifierait cet octet : un OUI constructeur est déjà unicast/global.
            (true, Some(base)) => {
                b[..3].copy_from_slice(&base.0[..3]);
            }
            _ => {
                b[0] &= !0x01; // unicast
                if local {
                    b[0] |= 0x02; // administrée localement
                }
            }
        }
        let m = Mac(b);
        if m.is_zero() { Mac::random(base, keep_oui, local) } else { m }
    }
}

impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = self.0;
        write!(
            f,
            "{:02X}-{:02X}-{:02X}-{:02X}-{:02X}-{:02X}",
            b[0], b[1], b[2], b[3], b[4], b[5]
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_formats() {
        let want = Mac([0x02, 0x1A, 0x2B, 0x3C, 0x4D, 0x5E]);
        for s in ["02-1A-2B-3C-4D-5E", "02:1a:2b:3c:4d:5e", "021A.2B3C.4D5E", "021a2b3c4d5e"] {
            assert_eq!(Mac::parse(s).unwrap(), want, "{s}");
        }
        assert!(Mac::parse("02-1A-2B-3C-4D").is_err());
        assert!(Mac::parse("ZZ1A2B3C4D5E").is_err());
    }

    #[test]
    fn display_and_registry() {
        let m = Mac([0x02, 0x1A, 0x2B, 0x3C, 0x4D, 0x5E]);
        assert_eq!(m.to_string(), "02-1A-2B-3C-4D-5E");
        assert_eq!(m.to_registry(), "021A2B3C4D5E");
    }

    #[test]
    fn validation() {
        assert!(Mac([1, 0, 0, 0, 0, 1]).validate_for_assignment().is_err());
        assert!(Mac([0; 6]).validate_for_assignment().is_err());
        assert_eq!(Mac([2, 0, 0, 0, 0, 1]).validate_for_assignment(), Ok(None));
        assert!(matches!(Mac([0, 0x1A, 0, 0, 0, 1]).validate_for_assignment(), Ok(Some(_))));
    }

    #[test]
    fn random_respects_flags() {
        let base = Mac([0x00, 0x1A, 0x2B, 0x3C, 0x4D, 0x5E]);
        for _ in 0..200 {
            let r = Mac::random(Some(base), false, true);
            assert!(!r.is_multicast() && r.is_locally_administered());
            let k = Mac::random(Some(base), true, false);
            assert_eq!(&k.0[..3], &base.0[..3]);
        }
    }
}
