ALPHABET = "ABCDEFGHIKLMNOPQRSTUVWXYZ"
PAD_LETTER = "X"


def normalize_text(text: str) -> str:
    text = text.upper().replace("J", "I")
    return "".join(ch for ch in text if ch in ALPHABET)


def build_matrix(key: str) -> list[list[str]]:
    normalized_key = normalize_text(key)
    letters: list[str] = list(dict.fromkeys(normalized_key))
    for letter in ALPHABET:
        if letter not in letters:
            letters.append(letter)
    return [letters[i:i + 5] for i in range(0, 25, 5)]


def find_position(matrix: list[list[str]], letter: str) -> tuple[int, int]:
    for r, row in enumerate(matrix):
        for c, ch in enumerate(row):
            if ch == letter:
                return r, c
    raise ValueError(f"Буквы {letter!r} нет в матрице")


def _split_bigrams(text: str) -> list[str]:
    bigrams: list[str] = []
    i = 0
    while i < len(text):
        a = text[i]
        if i + 1 < len(text):
            b = text[i + 1]
            if a == b:
                bigrams.append(a + PAD_LETTER)
                i += 1
            else:
                bigrams.append(a + b)
                i += 2
        else:
            bigrams.append(a + PAD_LETTER)
            i += 1
    return bigrams


def encrypt_text(text: str, key: str) -> tuple[str, list[list[str]]]:
    norm_text = normalize_text(text)
    norm_key = normalize_text(key)
    if not norm_text:
        raise ValueError("Текст не должен быть пустым")
    if not norm_key:
        raise ValueError("Ключ не должен быть пустым")

    matrix = build_matrix(norm_key)
    result = ""
    for bigram in _split_bigrams(norm_text):
        r1, c1 = find_position(matrix, bigram[0])
        r2, c2 = find_position(matrix, bigram[1])
        if r1 == r2:
            result += matrix[r1][(c1 + 1) % 5] + matrix[r2][(c2 + 1) % 5]
        elif c1 == c2:
            result += matrix[(r1 + 1) % 5][c1] + matrix[(r2 + 1) % 5][c2]
        else:
            result += matrix[r1][c2] + matrix[r2][c1]
    return result, matrix


def decrypt_text(text: str, key: str) -> tuple[str, list[list[str]]]:
    norm_text = normalize_text(text)
    norm_key = normalize_text(key)
    if not norm_text:
        raise ValueError("Текст не должен быть пустым")
    if not norm_key:
        raise ValueError("Ключ не должен быть пустым")
    if len(norm_text) % 2 != 0:
        raise ValueError("Длина шифртекста должна быть чётной")

    matrix = build_matrix(norm_key)
    result = ""
    for i in range(0, len(norm_text), 2):
        a, b = norm_text[i], norm_text[i + 1]
        r1, c1 = find_position(matrix, a)
        r2, c2 = find_position(matrix, b)
        if r1 == r2:
            result += matrix[r1][(c1 - 1) % 5] + matrix[r2][(c2 - 1) % 5]
        elif c1 == c2:
            result += matrix[(r1 - 1) % 5][c1] + matrix[(r2 - 1) % 5][c2]
        else:
            result += matrix[r1][c2] + matrix[r2][c1]
    return result, matrix