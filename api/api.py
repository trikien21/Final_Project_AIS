from flask import Flask, request, jsonify
from classic.caesar import CaesarCipher
from classic.vigenere import VigenereCipher
from classic.railfence import RailFenceCipher
from classic.playfair import PlayFairCipher
from classic.transposition import TranspositionCipher
from classic.cracker import CaesarCracker, VigenereCracker

app = Flask(__name__)

# Khởi tạo các thuật toán mã cổ điển
caesar_cipher = CaesarCipher()
vigenere_cipher = VigenereCipher()
railfence_cipher = RailFenceCipher()
playfair_cipher = PlayFairCipher()
transposition_cipher = TranspositionCipher()

caesar_cracker = CaesarCracker()
vigenere_cracker = VigenereCracker()


# ==================== CAESAR ====================
@app.route("/api/caesar/encrypt", methods=["POST"])
def caesar_encrypt():
    try:
        data = request.json
        plain_text = data['plain_text']
        key = int(data['key'])
        encrypted_text = caesar_cipher.encrypt(plain_text, key)
        return jsonify({'encrypted_message': encrypted_text, 'encrypted_text': encrypted_text})
    except (TypeError, KeyError, ValueError) as e:
        return jsonify({'error': str(e)}), 400


@app.route("/api/caesar/decrypt", methods=["POST"])
def caesar_decrypt():
    try:
        data = request.json
        cipher_text = data['cipher_text']
        key = int(data['key'])
        decrypted_text = caesar_cipher.decrypt(cipher_text, key)
        return jsonify({'decrypted_message': decrypted_text, 'decrypted_text': decrypted_text})
    except (TypeError, KeyError, ValueError) as e:
        return jsonify({'error': str(e)}), 400


# ==================== VIGENERE ====================
@app.route("/api/vigenere/encrypt", methods=["POST"])
def vigenere_encrypt():
    try:
        data = request.json
        plain_text = data['plain_text']
        key = data['key']
        encrypted_text = vigenere_cipher.encrypt(plain_text, key)
        return jsonify({'encrypted_text': encrypted_text})
    except (TypeError, KeyError, ValueError) as e:
        return jsonify({'error': str(e)}), 400


@app.route("/api/vigenere/decrypt", methods=["POST"])
def vigenere_decrypt():
    try:
        data = request.json
        cipher_text = data['cipher_text']
        key = data['key']
        decrypted_text = vigenere_cipher.decrypt(cipher_text, key)
        return jsonify({'decrypted_text': decrypted_text})
    except (TypeError, KeyError, ValueError) as e:
        return jsonify({'error': str(e)}), 400


# ==================== RAIL FENCE ====================
@app.route("/api/railfence/encrypt", methods=["POST"])
def railfence_encrypt():
    try:
        data = request.json
        plain_text = data['plain_text']
        key = int(data['key'])
        encrypted_text = railfence_cipher.encrypt(plain_text, key)
        return jsonify({'encrypted_text': encrypted_text})
    except (TypeError, KeyError, ValueError) as e:
        return jsonify({'error': str(e)}), 400


@app.route("/api/railfence/decrypt", methods=["POST"])
def railfence_decrypt():
    try:
        data = request.json
        cipher_text = data['cipher_text']
        key = int(data['key'])
        decrypted_text = railfence_cipher.decrypt(cipher_text, key)
        return jsonify({'decrypted_text': decrypted_text})
    except (TypeError, KeyError, ValueError) as e:
        return jsonify({'error': str(e)}), 400


# ==================== PLAYFAIR ====================
@app.route("/api/playfair/creatematrix", methods=["POST"])
def playfair_creatematrix():
    try:
        data = request.json
        key = data['key']
        matrix = playfair_cipher.create_playfair_matrix(key)
        return jsonify({'playfair_matrix': matrix})
    except (TypeError, KeyError, ValueError) as e:
        return jsonify({'error': str(e)}), 400


@app.route("/api/playfair/encrypt", methods=["POST"])
def playfair_encrypt():
    try:
        data = request.json
        plain_text = data['plain_text']
        key = data['key']
        encrypted_text = playfair_cipher.encrypt(plain_text, key)
        return jsonify({'encrypted_text': encrypted_text})
    except (TypeError, KeyError, ValueError) as e:
        return jsonify({'error': str(e)}), 400


@app.route("/api/playfair/decrypt", methods=["POST"])
def playfair_decrypt():
    try:
        data = request.json
        cipher_text = data['cipher_text']
        key = data['key']
        decrypted_text = playfair_cipher.decrypt(cipher_text, key)
        return jsonify({'decrypted_text': decrypted_text})
    except (TypeError, KeyError, ValueError) as e:
        return jsonify({'error': str(e)}), 400


# ==================== TRANSPOSITION ====================
@app.route("/api/transposition/encrypt", methods=["POST"])
def transposition_encrypt():
    try:
        data = request.json
        plain_text = data['plain_text']
        key = int(data['key'])
        encrypted_text = transposition_cipher.encrypt(plain_text, key)
        return jsonify({'encrypted_text': encrypted_text})
    except (TypeError, KeyError, ValueError) as e:
        return jsonify({'error': str(e)}), 400


@app.route("/api/transposition/decrypt", methods=["POST"])
def transposition_decrypt():
    try:
        data = request.json
        cipher_text = data['cipher_text']
        key = int(data['key'])
        decrypted_text = transposition_cipher.decrypt(cipher_text, key)
        return jsonify({'decrypted_text': decrypted_text})
    except (TypeError, KeyError, ValueError) as e:
        return jsonify({'error': str(e)}), 400


# ==================== CRACK (BỔ SUNG CHO CÂU 1) ====================
@app.route("/api/caesar/crack", methods=["POST"])
def caesar_crack():
    try:
        data = request.json
        res = caesar_cracker.crack(data['cipher_text'])
        return jsonify({
            'best_key': res['best_key'],
            'best_plaintext': res['best_plaintext'],
            'candidates': [{'key': k, 'plaintext': t} for k, t, _ in res['all_candidates']],
        })
    except (TypeError, KeyError, ValueError) as e:
        return jsonify({'error': str(e)}), 400


@app.route("/api/vigenere/crack", methods=["POST"])
def vigenere_crack():
    try:
        data = request.json
        res = vigenere_cracker.crack(data['cipher_text'])
        return jsonify({
            'key_length': res['key_length'],
            'recovered_key': res['recovered_key'],
            'plaintext': res['plaintext'],
        })
    except (TypeError, KeyError, ValueError) as e:
        return jsonify({'error': str(e)}), 400
    
    
if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
