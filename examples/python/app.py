import requests


def helper(value: str) -> str:
    return value


def main() -> None:
    response = requests.get("https://example.com", timeout=10)
    print(response.status_code, helper("demo"))


if __name__ == "__main__":
    main()
