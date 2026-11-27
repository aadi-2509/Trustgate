import json


def calculate_order_total(quantity, unit_price):

    quantity = int(quantity)
    unit_price = float(unit_price)

    if quantity < 0 or unit_price < 0:
        raise ValueError("Invalid order values")

    return round(quantity * unit_price, 2)


def health_check():

    return json.dumps({
        "service": "order-processing-api",
        "status": "healthy",
    })


if __name__ == "__main__":
    print(health_check())
