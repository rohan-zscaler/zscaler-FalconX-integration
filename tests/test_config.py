"""config.ini values are read literally: a % in a secret must not crash startup."""
import configparser

import auth.auth as auth


def test_percent_sign_in_password_is_read_literally():
    # tests/conftest.py sets password=pa%ss. Read with configparser's default
    # interpolation, that raised InterpolationSyntaxError when auth.py was imported.
    assert auth.zs_password == "pa%ss"


def test_default_interpolation_would_have_crashed(workdir):
    parser = configparser.ConfigParser()
    parser.read(workdir / "config.ini")
    try:
        parser["ZSCALER"]["password"]
    except configparser.InterpolationSyntaxError:
        return
    raise AssertionError("expected the old parser to fail on a % in the password")
