"""Return destinations for the account settings application."""

HOME = "/"


def login_destination(is_signed_in):
    return "/account" if is_signed_in else HOME
