from flask import Flask, render_template, request, jsonify
from scanner import run_scan
import validators

app = Flask(__name__)

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/scan", methods=["POST"])
def scan():
    url = request.json.get("url", "").strip()

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    if not validators.url(url):
        return jsonify({"error": "Invalid URL. Please enter a valid website address."}), 400

    results = run_scan(url)
    return jsonify(results)

if __name__ == "__main__":
    app.run(debug=True)
