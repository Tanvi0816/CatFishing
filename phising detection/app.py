from flask import Flask, render_template, request
from rules_engine import calculate_risk

app = Flask(__name__)

@app.route("/", methods=["GET", "POST"])
def index():
    result = None

    if request.method == "POST":
        url = request.form["url"]
        risk, status = calculate_risk(url)

        result = {
            "url": url,
            "risk": risk,
            "status": status
        }

    return render_template("index.html", result=result)

if __name__ == "__main__":
    app.run(debug=True)
