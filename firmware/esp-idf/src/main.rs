use esp_idf_hal::{
    gpio::{AnyInputPin, AnyOutputPin},
    peripherals::Peripherals,
    spi::{Dma, SpiDriver, SpiDriverConfig},
    uart::{
        config::{Config, Mode},
        UartDriver,
    },
    units::*,
};
use esp_idf_svc::{
    eth::{EspEth, EthDriver, SpiEthChipset},
    eventloop::EspSystemEventLoop,
    handle::RawHandle,
    nvs::EspDefaultNvsPartition,
};
use esp_idf_sys::{
    esp, esp_mac_type_t_ESP_MAC_ETH, esp_netif_t, esp_read_mac, EspError, QueueHandle_t,
};

esp_idf_sys::esp_app_desc!();

extern "C" {
    fn board_enable_boot_entropy();
    fn board_attach_ethernet(net: *mut esp_netif_t);
    fn board_boot_ready();
    fn ports_attach_event_queue(port: i32, queue: QueueHandle_t);
    #[cfg(feature = "usb-lte")]
    fn board_start_usb_lte();
}

fn main() -> Result<(), EspError> {
    esp_idf_sys::link_patches();
    esp_idf_svc::log::EspLogger::initialize_default();
    unsafe { board_enable_boot_entropy() };
    let peripherals = Peripherals::take()?;
    let pins = peripherals.pins;
    let events = EspSystemEventLoop::take()?;
    let _nvs = EspDefaultNvsPartition::take()?;

    let line = Config::default()
        .baudrate(9600_u32.Hz().into())
        .rx_fifo_size(4096)
        .tx_fifo_size(0)
        .queue_size(32);
    let rs232 = UartDriver::new(
        peripherals.uart1,
        pins.gpio1,
        pins.gpio2,
        None::<AnyInputPin>,
        None::<AnyOutputPin>,
        &line,
    )?;
    let rs485 = UartDriver::new(
        peripherals.uart2,
        pins.gpio15,
        pins.gpio16,
        None::<AnyInputPin>,
        Some(pins.gpio17),
        &line.mode(Mode::RS485HalfDuplex),
    )?;

    let mut mac = [0; 6];
    esp!(unsafe { esp_read_mac(mac.as_mut_ptr(), esp_mac_type_t_ESP_MAC_ETH) })?;
    let spi = SpiDriver::new(
        peripherals.spi2,
        pins.gpio13,
        pins.gpio11,
        Some(pins.gpio12),
        &SpiDriverConfig::new().dma(Dma::Auto(4096)),
    )?;
    let driver = EthDriver::new_spi(
        spi,
        pins.gpio10,
        Some(pins.gpio14),
        Some(pins.gpio9),
        SpiEthChipset::W5500,
        20_u32.MHz().into(),
        Some(&mac),
        Some(1),
        events,
    )?;
    let mut ethernet = EspEth::wrap(driver)?;
    unsafe {
        // The Rust drivers and netif stay alive for as long as the SDK workers.
        ports_attach_event_queue(1, rs232.event_queue().unwrap().as_raw());
        ports_attach_event_queue(2, rs485.event_queue().unwrap().as_raw());
        board_attach_ethernet(ethernet.netif().handle());
    }
    ethernet.start()?;
    unsafe {
        board_boot_ready();
        ognivo_device::start_services();
        #[cfg(feature = "usb-lte")]
        board_start_usb_lte();
    }

    // Initialize serial services even without a DHCP lease.
    loop {
        std::thread::park();
    }
}
