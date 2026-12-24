"""
줄 나누기. 구문 분석기, git, 편집기, 줄 단위 기록 파일은 줄바꿈 문자(`\\n`)로만 줄을 센다.
str.splitlines()는 폼피드나 U+2028 같은 문자에서도 줄을 나누므로 줄 번호가 어긋나고 기록 한 줄이 둘로 갈라진다.
작성자: 최진호
작성일: 2026-12-24
"""


def split_lines(text: str) -> list[str]:
    """`\\n`으로만 나눈 줄 목록. 줄 끝의 `\\r`은 떼고, 마지막 줄바꿈 뒤의 빈 줄은 세지 않는다."""
    lines = text.split("\n")
    if lines[-1] == "":
        lines.pop()
    return [line[:-1] if line.endswith("\r") else line for line in lines] if "\r" in text else lines


def lf_bytes(raw: bytes) -> bytes:
    """CRLF를 LF로 바꾼 내용. Windows용 git은 받은 파일의 줄바꿈을 바꾸므로, 파일의 해시를 만들거나 커밋된 내용과 비교할 때 쓴다."""
    return raw.replace(b"\r\n", b"\n")
