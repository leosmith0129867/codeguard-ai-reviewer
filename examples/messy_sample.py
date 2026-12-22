import os
import json

password = "super-secret-123"


def process(data, cache={}):
    result = eval(data)
    try:
        print(result)
    except:
        pass
    # TODO: refactor this whole function
    return result
