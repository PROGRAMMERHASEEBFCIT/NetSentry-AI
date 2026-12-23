import json
import os
import tempfile

from pathlib import Path

# Section 1: Configuration paths

PROJECT_ROOT = Path(__file__).resolve().parent.parent

CONFIG_DIRECTORY = PROJECT_ROOT / "config"

CONFIG_PATH = CONFIG_DIRECTORY / "settings.json"


# Section 2: Default application settings

DEFAULT_SETTINGS = {
    "capture_duration": 10,
    "icmp_threshold": 25,
    "port_scan_threshold": 10,
    "dns_frequency_threshold": 20,
    "dns_length_threshold": 100,
    "dns_label_threshold": 7,
}


# Section 3: Valid configuration ranges

SETTING_RANGES = {
    "capture_duration": (5, 300),
    "icmp_threshold": (1, 100),
    "port_scan_threshold": (2, 65535),
    "dns_frequency_threshold": (1, 100000),
    "dns_length_threshold": (1, 253),
    "dns_label_threshold": (1, 127),
}


# Section 4: Validate application settings


def validate_settings(settings):

    if not isinstance(settings, dict):

        raise ValueError("Settings must be a dictionary.")

    validated_settings = DEFAULT_SETTINGS.copy()

    for key, value in settings.items():

        if key not in DEFAULT_SETTINGS:

            raise ValueError(f"Unknown setting: {key}")

        if type(value) is not int:

            raise ValueError(f"{key} must be an integer.")

        minimum, maximum = SETTING_RANGES[key]

        if not minimum <= value <= maximum:

            raise ValueError(f"{key} must be between " f"{minimum} and {maximum}.")

        validated_settings[key] = value

    return validated_settings


# Section 5: Save application settings


def save_settings(settings):

    validated_settings = validate_settings(settings)

    CONFIG_DIRECTORY.mkdir(parents=True, exist_ok=True)

    temporary_path = None

    try:

        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=CONFIG_DIRECTORY,
            suffix=".tmp",
            delete=False,
        ) as file:

            temporary_path = Path(file.name)

            json.dump(validated_settings, file, indent=4)

        os.replace(temporary_path, CONFIG_PATH)

    finally:

        if temporary_path is not None:

            temporary_path.unlink(missing_ok=True)

    return validated_settings


# Section 6: Load application settings


def load_settings():

    if not CONFIG_PATH.exists():

        return save_settings(DEFAULT_SETTINGS.copy())

    with open(CONFIG_PATH, "r", encoding="utf-8") as file:

        settings = json.load(file)

    return validate_settings(settings)


# Section 7: Retrieve an individual setting


def get_setting(setting_name):

    settings = load_settings()

    if setting_name not in settings:

        raise KeyError(f"Unknown setting: {setting_name}")

    return settings[setting_name]


# Section 8: Update an individual setting


def update_setting(setting_name, value):

    settings = load_settings()

    settings[setting_name] = value

    return save_settings(settings)


# Section 9: Restore default settings


def reset_settings():

    return save_settings(DEFAULT_SETTINGS.copy())


# Section 10: Independent configuration test

if __name__ == "__main__":

    print("=" * 50)

    print("NetSentry AI - Configuration Manager")

    print("=" * 50)

    settings = load_settings()

    print("\nCurrent application settings:\n")

    for key, value in settings.items():

        print(f"{key}: {value}")

    print(f"\nConfiguration file: {CONFIG_PATH}")

    print("\nConfiguration loaded successfully.")
