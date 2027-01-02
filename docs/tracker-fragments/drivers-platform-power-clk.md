# Tracker Fragment — Platform / Power / Clock / GPIO Drivers (Agent 2/10 Lane)

- **Branch:** `feat/drivers-platform-power-clk`
- **Base:** `4a23fd245566fd9eb2c538fefc1cb0a145b1c273`
- **Crates Owned:** `crates/ferrux-cpufreq`, `crates/ferrux-clk`, `crates/ferrux-thermal`, `crates/ferrux-gpio`, `crates/ferrux-pinctrl`
- **Companion PR:** `feat/drivers-irq-acpi` (PR #219) covers `crates/ferrux-acpi` and `crates/ferrux-irq` (`drivers/acpi/`, `drivers/irqchip/`).
- **Status:** Complete (all 7 lane subsystems deepened with tests and READMEs; `ferrux-kernel` wiring pending)

## What Changed

- **`ferrux-cpufreq` (`drivers/cpufreq/`):** Added `Governor::Conservative { up_threshold, down_threshold }` with validation and hashing, `opp_count`, `opp_at`, `reset_stats`, test, and `README.md`.
- **`ferrux-clk` (`drivers/clk/`):** Added `lookup_by_name`, `parent`, `round_rate`, `set_rate` (closest-integer divider selection), test, and `README.md`.
- **`ferrux-thermal` (`drivers/thermal/`):** Added `zone_temp`, `get_trip`, safe `clear_critical_latch` (rejects clearing while any critical trip remains active with `Errno::Ebusy`), test, and `README.md`.
- **`ferrux-gpio` (`drivers/gpio/`):** Added `is_requested`, owner-gated `set_direction`, `set_edge_trigger`, `set_debounce` with nanosecond edge suppression in `record_edge_if_triggered`, test, and `README.md`.
- **`ferrux-pinctrl` (`drivers/pinctrl/`):** Added atomic preflight-validated `set_group_config`, `count_owned_by`, `owner_of`, `function_of`, test, and `README.md`.
