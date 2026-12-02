from flask import Flask, render_template, request
from detector import analyze_url

app = Flask(__name__, template_folder="../frontend/templates", static_folder="../frontend/static")

@app.route("/")
def home():
    return render_template("index.html")

@app.route("/check", methods=["POST"])
def check():
    url = request.form.get("url", "").strip()
    if not url:
        return render_template("index.html", error="Please enter a URL.")
    result = analyze_url(url)
    return render_template("result.html", result=result)

if __name__ == "__main__":
    app.run(debug=True)
