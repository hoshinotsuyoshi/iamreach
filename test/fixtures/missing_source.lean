import Iamreach
open Iamreach

-- Must NOT type-check: an API call of a move without a source.
def broken : Api := { action := act!"lambda:InvokeFunction", name := "lambda:InvokeFunction" }
