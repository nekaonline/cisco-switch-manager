"""آزمون تحلیل‌گرهای سلامت سخت‌افزار (CPU، حافظه، دما) و فرستنده‌گیرنده نوری (SFP)."""
import unittest

from app import device as dev

CPU_OUT = (
    "CPU utilization for five seconds: 8%/2%; one minute: 7%; five minutes: 6%\n"
    " PID Runtime(ms)     Invoked      uSecs   5Sec   1Min   5Min TTY Process\n"
    "   1           0          18          0  0.00%  0.00%  0.00%   0 Chunk Manager\n"
)

MEMORY_OUT = (
    "                Head    Total(b)     Used(b)     Free(b)   Lowest(b)  Largest(b)\n"
    "Processor   10A11AA0   521637412   123456789   398180623   390000000   380000000\n"
    "      I/O   4B000000    26214400    10000000    16214400    16000000    15000000\n"
)

TEMP_SIMPLE_OUT = (
    "Temperature Value: 35 Degree Celsius\n"
    "Temperature State: GREEN\n"
    "Yellow Threshold : 66 Degree Celsius\n"
    "Red Threshold    : 76 Degree Celsius\n"
)

TEMP_TABLE_OUT = (
    "SW  Sensor          Location          State       Reading   Range(min-max)\n"
    "--  --------------  ----------------  ----------  --------  ---------------\n"
    "1   Temp: Inlet     1                 GREEN       30C       <53C\n"
    "1   Temp: Hotspot   1                 GREEN       40C       <105C\n"
)

TRANSCEIVER_OUT = (
    "       Temperature  Voltage  Current   Tx Power    Rx Power\n"
    "Port   (Celsius)    (Volts)  (mA)      (dBm)       (dBm)\n"
    "------ -----------  -------  --------  ----------  ----------\n"
    "Gi1/0/1    34.0         3.30     6.6       -2.3        -3.9\n"
    "Gi1/0/2     N/A          N/A      N/A       N/A         N/A\n"
    "Gi1/0/24   28.5         3.29     35.1      -1.2        -2.1\n"
)


class TestCpuParser(unittest.TestCase):
    def test_parses_all_three_averages(self):
        result = dev.parse_cpu_utilization(CPU_OUT)
        self.assertEqual(result, {"five_sec": 8, "one_min": 7, "five_min": 6})

    def test_returns_none_for_empty_or_unrecognized_output(self):
        self.assertIsNone(dev.parse_cpu_utilization(""))
        self.assertIsNone(dev.parse_cpu_utilization("% Invalid input detected"))


class TestMemoryParser(unittest.TestCase):
    def test_parses_processor_row_and_computes_percent(self):
        result = dev.parse_memory_statistics(MEMORY_OUT)
        self.assertEqual(result["total"], 521637412)
        self.assertEqual(result["used"], 123456789)
        self.assertEqual(result["used_pct"], 24)

    def test_returns_none_when_no_processor_row(self):
        self.assertIsNone(dev.parse_memory_statistics("garbage output"))


class TestTemperatureParser(unittest.TestCase):
    def test_parses_simple_value_format(self):
        self.assertEqual(dev.parse_environment_temperature(TEMP_SIMPLE_OUT), 35)

    def test_parses_sensor_table_format_and_takes_hottest(self):
        self.assertEqual(dev.parse_environment_temperature(TEMP_TABLE_OUT), 40)

    def test_returns_none_when_no_sensor_found(self):
        self.assertIsNone(dev.parse_environment_temperature("no sensors here"))


class TestTransceiverParser(unittest.TestCase):
    def test_parses_present_and_absent_transceivers(self):
        rows = dev.parse_transceivers(TRANSCEIVER_OUT)
        self.assertEqual(len(rows), 3)
        gi1 = next(r for r in rows if r["port"] == "Gi1/0/1")
        self.assertTrue(gi1["present"])
        self.assertEqual(gi1["temp_c"], 34.0)
        self.assertEqual(gi1["rx_dbm"], -3.9)

    def test_absent_transceiver_has_none_values(self):
        rows = dev.parse_transceivers(TRANSCEIVER_OUT)
        gi2 = next(r for r in rows if r["port"] == "Gi1/0/2")
        self.assertFalse(gi2["present"])
        self.assertIsNone(gi2["temp_c"])
        self.assertIsNone(gi2["rx_dbm"])

    def test_header_and_separator_lines_are_not_matched_as_data(self):
        rows = dev.parse_transceivers(TRANSCEIVER_OUT)
        ports = {r["port"] for r in rows}
        self.assertNotIn("Port", ports)
        self.assertNotIn("------", ports)

    def test_empty_output_returns_empty_list(self):
        self.assertEqual(dev.parse_transceivers(""), [])


if __name__ == "__main__":
    unittest.main()
