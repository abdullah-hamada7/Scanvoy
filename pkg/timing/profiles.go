package timing

import (
	"time"
)

type Profile struct {
	Name              string
	MinRTTTimeout     time.Duration
	MaxRTTTimeout     time.Duration
	InitialRTTTimeout time.Duration
	MaxRetries        int
	ScanDelay         time.Duration
	MaxParallel       int
	MinRate           int
	MaxRate           int
}

var (
	T0Paranoid = Profile{
		Name:              "T0 (Paranoid)",
		MinRTTTimeout:     100 * time.Millisecond,
		MaxRTTTimeout:     300 * time.Second,
		InitialRTTTimeout: 5 * time.Minute,
		MaxRetries:        10,
		ScanDelay:         5 * time.Minute,
		MaxParallel:       1,
		MinRate:           0,
		MaxRate:           1,
	}

	T1Sneaky = Profile{
		Name:              "T1 (Sneaky)",
		MinRTTTimeout:     100 * time.Millisecond,
		MaxRTTTimeout:     15 * time.Second,
		InitialRTTTimeout: 15 * time.Second,
		MaxRetries:        7,
		ScanDelay:         15 * time.Second,
		MaxParallel:       1,
		MinRate:           0,
		MaxRate:           10,
	}

	T2Polite = Profile{
		Name:              "T2 (Polite)",
		MinRTTTimeout:     100 * time.Millisecond,
		MaxRTTTimeout:     10 * time.Second,
		InitialRTTTimeout: 1 * time.Second,
		MaxRetries:        5,
		ScanDelay:         400 * time.Millisecond,
		MaxParallel:       10,
		MinRate:           0,
		MaxRate:           100,
	}

	T3Normal = Profile{
		Name:              "T3 (Normal)",
		MinRTTTimeout:     100 * time.Millisecond,
		MaxRTTTimeout:     10 * time.Second,
		InitialRTTTimeout: 1 * time.Second,
		MaxRetries:        3,
		ScanDelay:         0,
		MaxParallel:       50,
		MinRate:           0,
		MaxRate:           1000,
	}

	T4Aggressive = Profile{
		Name:              "T4 (Aggressive)",
		MinRTTTimeout:     50 * time.Millisecond,
		MaxRTTTimeout:     1250 * time.Millisecond,
		InitialRTTTimeout: 500 * time.Millisecond,
		MaxRetries:        2,
		ScanDelay:         0,
		MaxParallel:       100,
		MinRate:           0,
		MaxRate:           5000,
	}

	T5Insane = Profile{
		Name:              "T5 (Insane)",
		MinRTTTimeout:     50 * time.Millisecond,
		MaxRTTTimeout:     300 * time.Millisecond,
		InitialRTTTimeout: 250 * time.Millisecond,
		MaxRetries:        1,
		ScanDelay:         0,
		MaxParallel:       500,
		MinRate:           0,
		MaxRate:           10000,
	}
)

func GetProfile(level int) Profile {
	switch level {
	case 0:
		return T0Paranoid
	case 1:
		return T1Sneaky
	case 2:
		return T2Polite
	case 3:
		return T3Normal
	case 4:
		return T4Aggressive
	case 5:
		return T5Insane
	default:
		return T3Normal
	}
}
