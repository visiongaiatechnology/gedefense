package main

import "github.com/visiongaiatechnology/gedefense/control/internal/contracts"

// ErrSuppressedByTestMode remains the package-main name for the sentinel owned
// by internal/contracts. It is the same error value, so errors.Is keeps working
// for every existing caller and test until the composition root is thinned out.
var ErrSuppressedByTestMode = contracts.ErrSuppressedByTestMode
