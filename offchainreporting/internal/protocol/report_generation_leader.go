package protocol

import (
	"sort"
	"time"

	"github.com/smartcontractkit/libocr/commontypes"
	"github.com/smartcontractkit/libocr/offchainreporting/types"
)

///////////////////////////////////////////////////////////
// Report Generation Leader (Algorithm 3)
///////////////////////////////////////////////////////////

type phase int

const (
	phaseObserve phase = iota
	phaseGrace
	phaseReport
	phaseFinal
)

var englishPhase = map[phase]string{
	phaseObserve: "observe",
	phaseGrace:   "grace",
	phaseReport:  "report",
	phaseFinal:   "final",
}

func (repgen *reportGenerationState) leaderReportContext() ReportContext {
	return ReportContext{repgen.config.ConfigDigest, repgen.e, repgen.leaderState.r}
}

///////////////////////////////////////////////////////////
// Report Generation Leader (Algorithm 4)
///////////////////////////////////////////////////////////

func (repgen *reportGenerationState) eventTRoundTimeout() {
	repgen.startRound()
}

// startRound is called upon initialization of the leaders' report-generation
// protocol instance, or when the round timer expires, indicating that it
// should start a new round.
//
// It broadcasts an observe-req message to all participants, and restarts the
// round timer.
func (repgen *reportGenerationState) startRound() {
	if repgen.leaderState.r > repgen.config.RMax {
		repgen.logger.Warn("ReportGeneration: new round number would be larger than RMax + 1. Looks like your connection to more than f other nodes is not working.", commontypes.LogFields{
			"round": repgen.leaderState.r,
			"f":     repgen.config.F,
			"RMax":  repgen.config.RMax,
		})
		return
	}
	rPlusOne := repgen.leaderState.r + 1
	if rPlusOne <= repgen.leaderState.r {
		repgen.logger.Error("ReportGeneration: round overflows, cannot start new round", commontypes.LogFields{
			"round": repgen.leaderState.r,
		})
		return
	}
	repgen.leaderState.r = rPlusOne
	repgen.leaderState.observe = make([]*SignedObservation, repgen.config.N())
	repgen.leaderState.report = make([]*AttestedReportOne, repgen.config.N())
	repgen.leaderState.phase = phaseObserve
	repgen.netSender.Broadcast(MessageObserveReq{Epoch: repgen.e, Round: repgen.leaderState.r})
	repgen.leaderState.tRound = time.After(repgen.config.DeltaRound)
}

// messageObserve is called when the current leader has received an "observe"
// message. If the leader has enough observations to construct a report, given
// this message, it kicks off the T_observe grace period, to allow slower
// oracles time to submit their observations. It only responds to these messages
// when in the observe or grace phases
func (repgen *reportGenerationState) messageObserve(msg MessageObserve, sender commontypes.OracleID) {
	if msg.Epoch != repgen.e {
		repgen.logger.Debug("Got MessageObserve for wrong epoch", commontypes.LogFields{
			"round":    repgen.leaderState.r,
			"sender":   sender,
			"msgEpoch": msg.Epoch,
			"msgRound": msg.Round,
		})
		return
	}

	if repgen.l != repgen.id {
		repgen.logger.Warn("Non-leader received MessageObserve", commontypes.LogFields{
			"round":  repgen.leaderState.r,
			"sender": sender,
			"msg":    msg,
		})
		return
	}

	// 在执行检查时，将msg.Round和repgen.leaderState.r进行比较
	if msg.Round != repgen.leaderState.r {
		repgen.logger.Debug("Got MessageObserve for wrong round", commontypes.LogFields{
			"round":    repgen.leaderState.r,
			"sender":   sender,
			"msgEpoch": msg.Epoch,
			"msgRound": msg.Round,
		})
		return
	}

	if repgen.leaderState.phase != phaseObserve && repgen.leaderState.phase != phaseGrace {
		repgen.logger.Debug("received MessageObserve after grace phase", commontypes.LogFields{
			"round": repgen.leaderState.r,
		})
		return
	}

	if repgen.leaderState.observe[sender] != nil {
		repgen.logger.Debug("already sent an observation", commontypes.LogFields{
			"round":  repgen.leaderState.r,
			"sender": sender,
		})
		return
	}

	if err := msg.SignedObservation.Verify(repgen.leaderReportContext(), repgen.config.OracleIdentities[sender].OffchainPublicKey); err != nil {
		repgen.logger.Warn("MessageObserve carries invalid SignedObservation", commontypes.LogFields{
			"round":  repgen.leaderState.r,
			"sender": sender,
			"msg":    msg,
			"error":  err,
		})
		return
	}

	repgen.logger.Debug("MessageObserve has valid SignedObservation", commontypes.LogFields{
		"round":    repgen.leaderState.r,
		"sender":   sender,
		"msgEpoch": msg.Epoch,
		"msgRound": msg.Round,
	})

	// 注意repgen.leaderState.observe是一个map，key是sender，value是*SignedObservation
	repgen.leaderState.observe[sender] = &msg.SignedObservation

	//upon (|{p_j ∈ P| observe[j] != ⊥}| > 2f) ∧ (phase = OBSERVE)
	switch repgen.leaderState.phase {
	// 每当一个收到的observation的签名通过验证时，leader会统计当前的observationCount
	case phaseObserve:
		observationCount := 0 // FUTUREWORK: Make this count constant-time with state counter
		for _, so := range repgen.leaderState.observe {
			if so != nil {
				observationCount++
			}
		}
		repgen.logger.Debug("One more observation", commontypes.LogFields{
			"round":                    repgen.leaderState.r,
			"observationCount":         observationCount,
			"requiredObservationCount": (2 * repgen.config.F) + 1,
		})
		if observationCount > 2*repgen.config.F {
			// Start grace period, to allow slower oracles to contribute observations
			repgen.logger.Debug("starting observation grace period", commontypes.LogFields{
				"round": repgen.leaderState.r,
			})
			repgen.leaderState.tGrace = time.After(repgen.config.DeltaGrace)
			repgen.leaderState.phase = phaseGrace
		}
	case phaseGrace:
		repgen.logger.Debug("accepted extra observation during grace period", nil)
	case phaseFinal:
		repgen.logger.Error("unexpected phase phaseFinal", commontypes.LogFields{"round": repgen.leaderState.r})
	case phaseReport:
		repgen.logger.Error("unexpected phase phaseReport", commontypes.LogFields{"round": repgen.leaderState.r})
	}
}

// eventTGraceTimeout is called by the leader when the grace period
// is over. It collates the signed observations it has received so far, and
// sends out a request for participants' signatures on the final report.
func (repgen *reportGenerationState) eventTGraceTimeout() {
	if repgen.leaderState.phase != phaseGrace {
		repgen.logger.Error("leader's phase conflicts tGrace timeout", commontypes.LogFields{
			"round": repgen.leaderState.r,
			"phase": englishPhase[repgen.leaderState.phase],
		})
		return
	}
	asos := []AttributedSignedObservation{}
	for oid, so := range repgen.leaderState.observe {
		if so != nil {
			asos = append(asos, AttributedSignedObservation{
				*so,
				commontypes.OracleID(oid),
			})
		}
	}
	sort.Slice(asos, func(i, j int) bool {
		return asos[i].SignedObservation.Observation.Less(asos[j].SignedObservation.Observation)
	})

	// 记录leader收集到的每个Observation的数值
	for i, aso := range asos {
		repgen.logger.Debug("Observations actually collected by the leader", commontypes.LogFields{
			"round":       repgen.leaderState.r,
			"index":       i,
			"observer":    aso.Observer,
			"observation": aso.SignedObservation.Observation.RawObservation().String(),
		})
	}

	// 只选择2f+1个数值最大的Observation
	requiredCount := 2*repgen.config.F + 1
	if len(asos) > requiredCount {
		// 选择最后2f+1个（即数值最大的2f+1个）
		asos = asos[len(asos)-requiredCount:]
		repgen.logger.Debug("Selected the 2f+1 largest observation values", commontypes.LogFields{
			"round":                repgen.leaderState.r,
			"totalObservations":    len(repgen.leaderState.observe),
			"selectedObservations": len(asos),
		})
	}

	repgen.netSender.Broadcast(MessageReportReq{
		repgen.e,
		// 此处广播的消息中的Round是leaderState.r
		repgen.leaderState.r,
		asos,
	})
	repgen.leaderState.phase = phaseReport
}

func (repgen *reportGenerationState) messageReport(msg MessageReport, sender commontypes.OracleID) {
	dropPrefix := "messageReport: dropping MessageReport due to "
	if msg.Epoch != repgen.e {
		repgen.logger.Debug(dropPrefix+"wrong epoch",
			commontypes.LogFields{"round": repgen.leaderState.r, "msgEpoch": msg.Epoch})
		return
	}
	if repgen.l != repgen.id {
		repgen.logger.Warn(dropPrefix+"not being leader of the current epoch",
			commontypes.LogFields{"round": repgen.leaderState.r})
		return
	}
	if msg.Round != repgen.leaderState.r {
		repgen.logger.Debug(dropPrefix+"wrong round",
			commontypes.LogFields{"round": repgen.leaderState.r, "msgRound": msg.Round})
		return
	}
	if repgen.leaderState.phase != phaseReport {
		repgen.logger.Debug(dropPrefix+"not being in report phase",
			commontypes.LogFields{"round": repgen.leaderState.r, "currentPhase": englishPhase[repgen.leaderState.phase]})
		return
	}
	if repgen.leaderState.report[sender] != nil {
		repgen.logger.Warn(dropPrefix+"having already received sender's report",
			commontypes.LogFields{"round": repgen.leaderState.r, "sender": sender, "msg": msg})
		return
	}

	a := types.OnChainSigningAddress(repgen.config.OracleIdentities[sender].OnChainSigningAddress)
	err := msg.Report.Verify(repgen.leaderReportContext(), a)
	if err != nil {
		repgen.logger.Error("could not validate signature", commontypes.LogFields{
			"round": repgen.leaderState.r,
			"error": err,
			"msg":   msg,
		})
		return
	}

	repgen.leaderState.report[sender] = &msg.Report
	// 每次存入一个report都要进行下面的检查

	// upon exists R s.t. |{p_j ∈ P | report[j]=(R,·)}| > f ∧ phase = REPORT
	{ // FUTUREWORK: make it non-quadratic time
		sigs := [][]byte{}
		for _, report := range repgen.leaderState.report {
			if report == nil {
				// 注意repgen.leaderState.report这个切片的索引是sender，因此这个切片中可能会有一部分key对应的value是空值
				continue
			}
			// 下面这里比对的是report中的AttributedObservations
			if report.AttributedObservations.Equal(msg.Report.AttributedObservations) {
				sigs = append(sigs, report.Signature)
			} else {
				repgen.logger.Warn("received disparate reports messages", commontypes.LogFields{
					"round":          repgen.leaderState.r,
					"previousReport": report,
					"msgReport":      msg,
				})
			}
		}

		if repgen.config.F < len(sigs) {
			repgen.netSender.Broadcast(MessageFinal{
				repgen.e,
				repgen.leaderState.r,
				// 根据上下文，感觉AttestedReportMany的含义是report中仅仅包含一个签名，AttestedReportOne中包含多个签名
				AttestedReportMany{
					msg.Report.AttributedObservations,
					sigs,
				},
			})
			repgen.leaderState.phase = phaseFinal
		}
	}
}
