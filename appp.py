
from flask import Flask, render_template, request
from contextlib import redirect_stdout
from io import StringIO
import phsishing

app = Flask(__name__)


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/scanner", methods=["GET", "POST"])
def scanner():

    report = ""
    target = ""

    if request.method == "POST":

        target = request.form.get("target", "").strip()

        if target:
            output = StringIO()

            try:
                with redirect_stdout(output):
                    phsishing.scan(target)

                report = output.getvalue()

            except Exception as error:
                report = "Scan error: " + str(error)

    return render_template(
        "scanner.html",
        report=report,
        target=target
    )


@app.route("/about")
def about():
    return render_template("about.html")


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )
