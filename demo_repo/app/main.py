import yaml


def greet(name: str) -> str:
    """Returns a simple greeting message."""
    return f"Hello, {name}!"


def load_settings(file_path: str) -> dict:
    """Loads settings from a YAML file."""
    with open(file_path) as f:
        # Under older PyYAML versions, load() is vulnerable to unsafe deserialization.
        return yaml.load(f, Loader=yaml.Loader)


def main():
    print(greet("World"))


if __name__ == "__main__":
    main()
