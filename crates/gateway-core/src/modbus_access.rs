//! Политика Modbus, общая для прямого обмена и локального опроса.
use crate::config::Serial;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Range {
    first: u16,
    last: u16,
    unit: u8,
    reserved: u8,
}

/// Компактный снимок политики передаётся вместе с UART-настройками через FFI.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct ModbusAccess {
    units: [u8; 32],
    writes: u32,
    ranges: [Range; 16],
}

impl ModbusAccess {
    pub fn from_config(config: &Serial) -> Option<Self> {
        if !config.valid_permissions() {
            return None;
        }
        let mut policy = Self::default();
        for &unit in &config.allowed_unit_ids {
            policy.units[usize::from(unit / 8)] |= 1 << (unit % 8);
        }
        for &function in &config.allowed_write_functions {
            policy.writes |= 1 << function;
        }
        for (target, range) in policy.ranges.iter_mut().zip(&config.write_ranges) {
            *target = Range {
                unit: range.unit_id,
                first: range.first_address,
                last: range.last_address,
                reserved: 0,
            };
        }
        Some(policy)
    }

    pub fn permits(&self, unit: u8, function: u8, first: u16, last: u16) -> bool {
        if !(1..=247).contains(&unit)
            || first > last
            || self.units[usize::from(unit / 8)] & (1 << (unit % 8)) == 0
        {
            return false;
        }
        match function {
            1..=4 => true,
            5 | 6 | 15 | 16 if self.writes & (1 << function) != 0 => self
                .ranges
                .iter()
                .any(|range| range.unit == unit && range.first <= first && last <= range.last),
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, WriteRange};

    #[test]
    fn requires_permission_for_the_entire_write_range() {
        let mut uart = Config::bench("relay.test", 443).ports.rs485;
        let defaults = ModbusAccess::from_config(&uart).unwrap();
        assert!(defaults.permits(1, 4, 0, 1));
        assert!(!defaults.permits(0, 4, 0, 1));
        assert!(!defaults.permits(1, 16, 10, 11));

        uart.allowed_unit_ids.push(247);
        uart.allowed_write_functions.push(16);
        uart.write_ranges.push(WriteRange {
            unit_id: 247,
            first_address: 10,
            last_address: 14,
        });
        let policy = ModbusAccess::from_config(&uart).unwrap();
        assert!(policy.permits(247, 16, 10, 14));
        assert!(!policy.permits(247, 16, 10, 15));
        assert!(!policy.permits(247, 16, 14, 10));
        assert!(!policy.permits(247, 6, 10, 10));
        assert!(!policy.permits(1, 16, 10, 14));
        assert!(!policy.permits(248, 4, 0, 1));
    }
}
