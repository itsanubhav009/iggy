// Licensed to the Apache Software Foundation (ASF) under one
// or more contributor license agreements.  See the NOTICE file
// distributed with this work for additional information
// regarding copyright ownership.  The ASF licenses this file
// to you under the Apache License, Version 2.0 (the
// "License"); you may not use this file except in compliance
// with the License.  You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing,
// software distributed under the License is distributed on an
// "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
// KIND, either express or implied.  See the License for the
// specific language governing permissions and limitations
// under the License.

//! Assess, roll, restart, restore, resume and cancel an in-place upgrade of one supervised Apache Iggy deployment.

use clap::{Args, Parser, Subcommand};
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;
use strum::IntoEnumIterator;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, Registry, fmt};
use upgrade::assessment::{
    Assessment, AssessmentError, AssessmentRequest, BlockerKind, ControlProof, Supervision, assess,
};
use upgrade::catalog::{candidate_identity, compiled_matrix, historical_identities};
use upgrade::cluster_control::{ClusterControl, ControlError, MemberRole, SdkClusterControl};
use upgrade::deployment::{Deployment, DeploymentError};
use upgrade::ids::{NodeSlot, PlanGeneration};
use upgrade::journal::{ControlJournal, JournalEntry, JournalError, PlanState, RecordSequence};
use upgrade::matrix::StepMode;
use upgrade::migrate::{self, Action, MigrationError};
use upgrade::release::ReleaseKey;
use upgrade::restart::{
    AssessmentInputs, BackupSettings, COORDINATED_JOURNAL, Canary, CoordinatedKind,
    CoordinatedPlan, CoordinatedRestart, IdentityProof, LocalRestartExecutor, PinnedBuild,
    PlannedSlot, RECOVERY_SUFFIX, RecoveryRecord, RestartError, RestartSettings, RunOutcome,
    recovery_record_path,
};
use upgrade::rolling::{
    CANCEL_MARKER, RollProgress, RollingController, RollingError, RollingPlan, RollingPolicy,
    Survey, deployment_observation, rolling_plan, survey,
};
use upgrade::selection::{self, FileSelectors, SelectionError};
use upgrade::staging::{self, CONVERSION_REFUSAL, StagingError, StagingRequest};
use upgrade::supervisor::{
    LocalExecutor, SelectedExecutable, Supervisor, SupervisorError, digest_file,
};

const REFUSED: u8 = 2;
const HALTED: u8 = 3;
const DEFAULT_GROWTH_ALLOWANCE: u64 = 1 << 30;

#[derive(Debug, Parser)]
#[command(name = "iggy-upgrade", version, about)]
struct Cli {
    /// The deployment file: slots, executables, data directories, journal and cluster access.
    #[arg(long, short)]
    deployment: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Explain every route to the target build and what blocks it. Changes nothing.
    Assess(AssessArguments),
    /// Plan and run a rolling upgrade to the target build, one node at a time.
    Roll(RollArguments),
    /// Print the open or newest plan from the journal without taking it over.
    Status(StatusArguments),
    /// Continue a halted plan once its recovery choice was taken.
    Resume,
    /// Stop dispatching, finish the step in flight and close its window.
    Cancel,
    /// Stop every slot, back up, rehearse, select and start the target build together.
    Restart(RestartArguments),
    /// Copy a stopped tree byte for byte into a new generation directory.
    Stage(StageArguments),
    /// Reconcile every local selector with the journal, or check one start against it.
    Select(SelectArguments),
    /// Stop every slot and return all of them to a coordinated backup.
    Restore(RestoreArguments),
    #[command(about = "Hand over to an independent destination or abort before grant")]
    Migrate {
        #[arg(long, required_unless_present = "abort", conflicts_with = "abort")]
        config: Option<PathBuf>,
        #[arg(long)]
        abort: bool,
    },
    #[command(about = "Stop the source and release its disks after the recovery window")]
    Retire,
}

#[derive(Debug, Args)]
struct AssessArguments {
    /// The absolute path of the target executable.
    #[arg(long)]
    target: PathBuf,
    /// Print the assessment as JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct RollArguments {
    /// The absolute path of the target executable.
    #[arg(long)]
    target: PathBuf,
    /// The slots in the order they restart, followers first and the primary last when absent.
    #[arg(long, value_delimiter = ',')]
    order: Option<Vec<u8>>,
}

#[derive(Debug, Args)]
struct StatusArguments {
    /// Print the plan as JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct RestartArguments {
    /// The absolute path of the target executable.
    #[arg(long, required_unless_present_any = ["resume", "cancel"])]
    target: Option<PathBuf>,
    /// The catalog line of a target that predates `--build-identity`, as `<server version>/<wire revision>`.
    #[arg(long)]
    target_release: Option<String>,
    /// The configuration file the target starts with, instead of each slot's own.
    #[arg(long)]
    target_configuration: Option<PathBuf>,
    /// The catalog line of a running build that predates `--build-identity`.
    #[arg(long)]
    source_release: Option<String>,
    /// The directory of backup generations, outside every data directory.
    #[arg(long, required_unless_present_any = ["resume", "cancel"])]
    backup: Option<PathBuf>,
    /// The directory of rehearsal clones, outside every data directory.
    #[arg(long, required_unless_present_any = ["resume", "cancel"])]
    rehearsal: Option<PathBuf>,
    /// A partition whose messages prove the data, as `stream/topic/partition`.
    #[arg(long = "canary")]
    canaries: Vec<Canary>,
    /// An object-store root the slots write to, backed up with the disks.
    #[arg(long = "object-store")]
    object_stores: Vec<PathBuf>,
    /// Bytes every copy leaves free on its volume.
    #[arg(long, default_value_t = 0)]
    reserve: u64,
    /// Bytes a rehearsal clone may grow while the target boots on it.
    #[arg(long, default_value_t = DEFAULT_GROWTH_ALLOWANCE)]
    growth_allowance: u64,
    /// Continue the open coordinated plan once its recovery choice was taken.
    #[arg(long, conflicts_with = "cancel")]
    resume: bool,
    /// Cancel the open coordinated plan, which is refused once it selected the target.
    #[arg(long)]
    cancel: bool,
}

#[derive(Debug, Args)]
struct StageArguments {
    /// The stopped tree to copy.
    #[arg(long)]
    source: PathBuf,
    /// The new generation directory.
    #[arg(long)]
    into: PathBuf,
    /// Bytes the copy leaves free on its volume.
    #[arg(long, default_value_t = 0)]
    reserve: u64,
    /// Convert the formats while copying. Refused: no qualified converter exists.
    #[arg(long)]
    convert: bool,
}

#[derive(Debug, Args)]
struct SelectArguments {
    /// Only check whether `--executable` may start `--slot` now. Writes nothing.
    #[arg(long, requires_all = ["slot", "executable"])]
    check: bool,
    /// The slot to check.
    #[arg(long)]
    slot: Option<u8>,
    /// The executable the service manager is about to start.
    #[arg(long)]
    executable: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct RestoreArguments {
    /// The directory of backup generations.
    #[arg(long, required_unless_present = "resume")]
    backup: Option<PathBuf>,
    /// The restart plan generation whose backup to restore, the newest when absent.
    #[arg(long)]
    generation: Option<u64>,
    /// Bytes the staged copies leave free on their volumes.
    #[arg(long, default_value_t = 0)]
    reserve: u64,
    /// Continue the open restore once its recovery choice was taken.
    #[arg(long)]
    resume: bool,
}

#[derive(Debug, thiserror::Error)]
enum CommandError {
    #[error(transparent)]
    Migration(Box<MigrationError>),
    #[error(transparent)]
    Deployment(#[from] DeploymentError),
    #[error(transparent)]
    Journal(#[from] JournalError),
    #[error(transparent)]
    Rolling(#[from] RollingError),
    #[error(transparent)]
    Supervisor(#[from] SupervisorError),
    #[error(transparent)]
    Control(#[from] ControlError),
    #[error(transparent)]
    Assessment(#[from] AssessmentError),
    #[error("the compiled support matrix is invalid: {0}")]
    Catalog(#[from] semver::Error),
    #[error("cannot write the output: {0}")]
    Output(#[from] io::Error),
    #[error("cannot encode the output: {0}")]
    Encode(#[from] serde_json::Error),
    #[error(transparent)]
    Restart(#[from] RestartError),
    #[error(transparent)]
    Staging(#[from] StagingError),
    #[error(transparent)]
    Selection(#[from] SelectionError),
    #[error("plan {0} is still open, resume or cancel it first")]
    PlanOpen(u64),
    #[error("coordinated plan {0} is still open, resume or cancel it first")]
    CoordinatedPlanOpen(u64),
    #[error("the slots run different executables, a coordinated plan needs one source build")]
    MixedSource,
    #[error("{0} names no build line of the catalog, expected <server version>/<wire revision>")]
    UnknownRelease(String),
    #[error("{0} holds no recovery record")]
    NoRecoveryRecord(PathBuf),
}

impl From<MigrationError> for CommandError {
    fn from(error: MigrationError) -> Self {
        Self::Migration(Box::new(error))
    }
}

struct Assessed {
    survey: Survey,
    target: SelectedExecutable,
    assessment: Assessment,
}

#[tokio::main]
async fn main() -> ExitCode {
    Registry::default()
        .with(fmt::layer().with_writer(io::stderr))
        .with(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("INFO")))
        .init();
    let cli = Cli::parse();
    match run(cli).await {
        Ok(code) => code,
        Err(error) => {
            tracing::error!("The upgrade command failed: {error}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<ExitCode, CommandError> {
    let deployment = Deployment::load(&cli.deployment)?;
    match cli.command {
        Command::Migrate { config, abort } => {
            let action = if abort {
                Action::Abort
            } else {
                Action::Start(config.ok_or(MigrationError::Settings)?)
            };
            migrate::execute(&cli.deployment, action).await?;
            status(&deployment, false)
        }
        Command::Retire => {
            migrate::execute(&cli.deployment, Action::Retire).await?;
            status(&deployment, false)
        }
        Command::Resume if migrate::pending(&deployment)? => {
            migrate::execute(&cli.deployment, Action::Resume).await?;
            status(&deployment, false)
        }
        Command::Assess(arguments) => assess_target(&deployment, &arguments).await,
        Command::Roll(arguments) => roll(&deployment, arguments).await,
        Command::Status(arguments) => status(&deployment, arguments.json),
        Command::Resume => resume(&deployment).await,
        Command::Cancel => cancel(&deployment).await,
        Command::Restart(arguments) => restart(&deployment, arguments).await,
        Command::Stage(arguments) => stage(&arguments),
        Command::Select(arguments) => select(&deployment, &arguments),
        Command::Restore(arguments) => restore(&deployment, &arguments).await,
    }
}

async fn assess_target(
    deployment: &Deployment,
    arguments: &AssessArguments,
) -> Result<ExitCode, CommandError> {
    let (cluster, mut executor) = actuators(deployment)?;
    let modes: Vec<StepMode> = StepMode::iter().collect();
    let assessed = assessed(
        deployment,
        &cluster,
        &mut executor,
        &arguments.target,
        &modes,
    )
    .await?;
    if arguments.json {
        print(&serde_json::to_string_pretty(&assessed.assessment)?)?;
    } else {
        print(&assessed.assessment.explain())?;
    }
    let digest = assessed.assessment.digest;
    match ControlJournal::<CoordinatedPlan>::open(&coordinated_journal(deployment)) {
        Ok((mut journal, _)) => {
            let _: RecordSequence = journal.append(JournalEntry::Assessed { digest })?;
            print(&format!("Assessment digest {digest} was journaled."))?;
        }
        Err(JournalError::Locked(_)) => print(&format!(
            "Assessment digest {digest}. A running plan holds the journal, so it was not journaled."
        ))?,
        Err(error) => return Err(error.into()),
    }
    Ok(if assessed.assessment.is_executable() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(REFUSED)
    })
}

async fn roll(deployment: &Deployment, arguments: RollArguments) -> Result<ExitCode, CommandError> {
    let (journal, _) = ControlJournal::<RollingPlan>::open(&deployment.journal)?;
    migrate::ensure_available(deployment)?;
    if let Some(open) = journal.state().open_plan() {
        return Err(CommandError::PlanOpen(open.generation.0));
    }
    let coordinated = coordinated_journal(deployment);
    if coordinated.exists()
        && let Some(open) = ControlJournal::<CoordinatedPlan>::inspect(&coordinated)?.open_plan()
    {
        return Err(CommandError::CoordinatedPlanOpen(open.generation.0));
    }
    let (cluster, mut executor) = actuators(deployment)?;
    let assessed = assessed(
        deployment,
        &cluster,
        &mut executor,
        &arguments.target,
        &[StepMode::Rolling],
    )
    .await?;
    if !assessed.assessment.is_executable() {
        print(&assessed.assessment.explain())?;
        return Ok(ExitCode::from(REFUSED));
    }
    let order = arguments
        .order
        .map(|order| order.into_iter().map(NodeSlot).collect());
    let plan = rolling_plan(&assessed.survey, assessed.target, order)?;
    let mut controller = RollingController::new(
        journal,
        cluster,
        executor,
        RollingPolicy::from(deployment.policy),
    );
    let _: PlanGeneration = controller.accept(plan, &assessed.assessment)?;
    report(controller.drive(false).await?)
}

async fn restart(
    deployment: &Deployment,
    arguments: RestartArguments,
) -> Result<ExitCode, CommandError> {
    let (rolling, _) = ControlJournal::<RollingPlan>::open(&deployment.journal)?;
    migrate::ensure_available(deployment)?;
    if let Some(open) = rolling.state().open_plan() {
        return Err(CommandError::PlanOpen(open.generation.0));
    }
    let mut controller = coordinated_controller(deployment)?;
    let open = controller
        .journal()
        .state()
        .open_plan()
        .map(|plan| plan.generation.0);
    if arguments.cancel {
        let _: PlanGeneration = controller.cancel()?;
        return coordinated_report(controller.run().await?);
    }
    if arguments.resume {
        controller.resume()?;
        return coordinated_report(controller.run().await?);
    }
    if let Some(open) = open {
        return Err(CommandError::CoordinatedPlanOpen(open));
    }
    let (Some(target), Some(backup), Some(rehearsal)) =
        (arguments.target, arguments.backup, arguments.rehearsal)
    else {
        return Ok(ExitCode::from(REFUSED));
    };
    let source = pinned(
        &source_executable(deployment)?,
        arguments.source_release.as_deref(),
        None,
    )?;
    let target = pinned(
        &target,
        arguments.target_release.as_deref(),
        arguments.target_configuration,
    )?;
    let backup = BackupSettings {
        root: backup,
        rehearsal,
        object_stores: arguments.object_stores,
        reserve: arguments.reserve,
        growth_allowance: arguments.growth_allowance,
    };
    let slots = controller.executor_mut().planned_slots(&source, &target)?;
    let (cluster, _) = actuators(deployment)?;
    let observation = controller
        .executor_mut()
        .observe(cluster.lifetime().await?, &slots, &source, &backup)
        .await?;
    let control = ControlProof {
        supervision: if slots.values().all(|planned| planned.process.is_some()) {
            Supervision::ExclusiveLocal
        } else {
            Supervision::External
        },
        restart_policies_disabled: deployment.restart_policies_disabled,
    };
    let request = AssessmentRequest {
        target: target.identity.key.clone(),
        profile: deployment.profile(&[StepMode::CoordinatedRestart]),
    };
    let assessment = assess(&compiled_matrix()?, &request, &observation, &control)?;
    // The plan itself takes the backup, so a missing recovery point is the one blocker it accepts.
    if assessment.selected.is_none()
        || assessment
            .blockers
            .iter()
            .any(|blocker| blocker.kind != BlockerKind::NoRecoveryPoint)
    {
        print(&assessment.explain())?;
        return Ok(ExitCode::from(REFUSED));
    }
    print(&format!("Assessment digest {}.", assessment.digest))?;
    let plan = CoordinatedPlan {
        kind: CoordinatedKind::Restart,
        source,
        target,
        slots,
        backup,
        canaries: arguments.canaries,
        assessment: Some(AssessmentInputs {
            request,
            observation,
            control,
        }),
        recovery: None,
    };
    let _: PlanGeneration = controller.accept(assessment.digest, plan)?;
    let outcome = controller.run().await?;
    drop(rolling);
    coordinated_report(outcome)
}

fn stage(arguments: &StageArguments) -> Result<ExitCode, CommandError> {
    if arguments.convert {
        print(CONVERSION_REFUSAL)?;
        return Ok(ExitCode::from(REFUSED));
    }
    let staged = staging::stage(
        &StagingRequest {
            source: arguments.source.clone(),
            generation: arguments.into.clone(),
            reserve: arguments.reserve,
            quota: None,
        },
        |_| ControlFlow::Continue(()),
    )?;
    print(&format!(
        "Staged {} into {}: {} entries, {} bytes, {} placement, manifest {} with digest {}. Nothing was converted.",
        arguments.source.display(),
        staged.generation.display(),
        staged.manifest.entries.len(),
        staged.manifest.bytes,
        staged.manifest.placement,
        staged.manifest_path.display(),
        staged.digest
    ))?;
    Ok(ExitCode::SUCCESS)
}

fn select(deployment: &Deployment, arguments: &SelectArguments) -> Result<ExitCode, CommandError> {
    let directory = coordinated_journal(deployment);
    if let (true, Some(slot), Some(executable)) =
        (arguments.check, arguments.slot, &arguments.executable)
    {
        migrate::ensure_available(deployment)?;
        let state = if directory.try_exists().map_err(CommandError::Output)? {
            Some(ControlJournal::<CoordinatedPlan>::inspect(&directory)?)
        } else {
            None
        };
        let selection = state.as_ref().and_then(|state| state.selection.as_ref());
        if let Some(selected) = selection {
            check_directories(deployment, &selected.slots)?;
        }
        let digest = digest_file(executable)?;
        return match selection::check(selection, NodeSlot(slot), digest, &mut FileSelectors) {
            Ok(()) => {
                print(&format!("Slot {slot} may start {}.", executable.display()))?;
                Ok(ExitCode::SUCCESS)
            }
            Err(error) => {
                print(&format!("Slot {slot} stays stopped: {error}"))?;
                Ok(ExitCode::from(REFUSED))
            }
        };
    }
    let (_rolling, _) = ControlJournal::<RollingPlan>::open(&deployment.journal)?;
    migrate::ensure_available(deployment)?;
    let (journal, _) = ControlJournal::<CoordinatedPlan>::open(&directory)?;
    let directories: BTreeMap<NodeSlot, PathBuf> = deployment
        .launches()
        .into_iter()
        .map(|launch| (launch.slot, launch.data_directory))
        .collect();
    match selection::reconcile(
        journal.state().selection.as_ref(),
        &directories,
        &mut FileSelectors,
    ) {
        Ok(reconciliation) => {
            print(&format!(
                "Selectors rewritten: {:?}. Selectors already matching: {:?}.",
                reconciliation.rewritten, reconciliation.matched
            ))?;
            Ok(ExitCode::SUCCESS)
        }
        Err(error) => {
            print(&format!("Every slot stays stopped: {error}"))?;
            Ok(ExitCode::from(REFUSED))
        }
    }
}

fn check_directories(
    deployment: &Deployment,
    slots: &BTreeMap<NodeSlot, selection::SlotSelection>,
) -> Result<(), CommandError> {
    if deployment.slots.len() != slots.len()
        || deployment.slots.iter().any(|entry| {
            slots
                .get(&NodeSlot(entry.slot))
                .is_none_or(|choice| choice.data_directory != entry.data_directory)
        })
    {
        return Err(
            RestartError::InvalidPlan("the recorded disks differ from the deployment").into(),
        );
    }
    Ok(())
}

async fn restore(
    deployment: &Deployment,
    arguments: &RestoreArguments,
) -> Result<ExitCode, CommandError> {
    let (rolling, _) = ControlJournal::<RollingPlan>::open(&deployment.journal)?;
    migrate::ensure_available(deployment)?;
    if let Some(open) = rolling.state().open_plan() {
        return Err(CommandError::PlanOpen(open.generation.0));
    }
    let mut controller = coordinated_controller(deployment)?;
    if arguments.resume {
        controller.resume()?;
        return coordinated_report(controller.run().await?);
    }
    if let Some(open) = controller.journal().state().open_plan() {
        return Err(CommandError::CoordinatedPlanOpen(open.generation.0));
    }
    let Some(backup) = &arguments.backup else {
        return Ok(ExitCode::from(REFUSED));
    };
    let path = match arguments.generation {
        Some(generation) => recovery_record_path(backup, PlanGeneration(generation)),
        None => newest_recovery_record(backup)?,
    };
    let recovery = RecoveryRecord::load(&path)?;
    check_directories(deployment, &recovery.slots)?;
    let mut slots = BTreeMap::new();
    for (slot, choice) in &recovery.slots {
        let process = controller
            .executor_mut()
            .supervisor()
            .occupants(*slot)?
            .first()
            .copied();
        let _: Option<PlannedSlot> = slots.insert(
            *slot,
            PlannedSlot {
                data_directory: choice.data_directory.clone(),
                root: choice.root,
                process,
                source_configuration: choice.configuration,
                target_configuration: choice.configuration,
            },
        );
    }
    let plan = CoordinatedPlan {
        kind: CoordinatedKind::Restore,
        source: recovery.build.clone(),
        target: recovery.build.clone(),
        slots,
        backup: BackupSettings {
            root: backup.clone(),
            rehearsal: backup.clone(),
            object_stores: recovery
                .backup
                .object_stores
                .iter()
                .map(|copy| copy.source.clone())
                .collect(),
            reserve: arguments.reserve,
            growth_allowance: 0,
        },
        canaries: recovery
            .cutoff
            .partitions
            .iter()
            .map(|partition| partition.canary.clone())
            .collect(),
        assessment: None,
        recovery: Some(recovery.clone()),
    };
    let _: PlanGeneration = controller.accept(recovery.backup.recovery_point, plan)?;
    let outcome = controller.run().await?;
    drop(rolling);
    coordinated_report(outcome)
}

fn status(deployment: &Deployment, json: bool) -> Result<ExitCode, CommandError> {
    if let Some(transfer) = migrate::status(deployment)? {
        print(&transfer)?;
        return Ok(ExitCode::SUCCESS);
    }
    let state = ControlJournal::<RollingPlan>::inspect(&deployment.journal)?;
    let Some(plan) = state.open_plan().or_else(|| state.latest_plan()) else {
        print("No plan was ever accepted.")?;
        return Ok(ExitCode::SUCCESS);
    };
    if json {
        print(&serde_json::to_string_pretty(plan)?)?;
    } else {
        print(&describe(plan))?;
    }
    Ok(ExitCode::SUCCESS)
}

async fn resume(deployment: &Deployment) -> Result<ExitCode, CommandError> {
    let (journal, _) = ControlJournal::<RollingPlan>::open(&deployment.journal)?;
    migrate::ensure_available(deployment)?;
    let mut controller = controller(deployment, journal)?;
    report(controller.drive(true).await?)
}

async fn cancel(deployment: &Deployment) -> Result<ExitCode, CommandError> {
    let journal = match ControlJournal::<RollingPlan>::open(&deployment.journal) {
        Ok((journal, _)) => journal,
        Err(JournalError::Locked(directory)) => {
            fs::write(directory.join(CANCEL_MARKER), b"")?;
            print("A running controller holds the journal. It cancels before its next step.")?;
            return Ok(ExitCode::SUCCESS);
        }
        Err(error) => return Err(error.into()),
    };
    let mut controller = controller(deployment, journal)?;
    if controller
        .journal()
        .state()
        .open_plan()
        .is_some_and(|plan| !plan.cancel_requested)
    {
        controller.request_cancel()?;
    }
    report(controller.drive(false).await?)
}

fn controller(
    deployment: &Deployment,
    journal: ControlJournal<RollingPlan>,
) -> Result<RollingController<SdkClusterControl, LocalExecutor>, CommandError> {
    let (cluster, executor) = actuators(deployment)?;
    Ok(RollingController::new(
        journal,
        cluster,
        executor,
        RollingPolicy::from(deployment.policy),
    ))
}

fn actuators(deployment: &Deployment) -> Result<(SdkClusterControl, LocalExecutor), CommandError> {
    let cluster = SdkClusterControl::new(
        deployment.endpoints(),
        deployment.credentials()?,
        deployment.call_timeout(),
    )?;
    let executor = LocalExecutor::new(
        Supervisor::new(deployment.launches())?,
        deployment.stop_grace(),
        RollingPolicy::from(deployment.policy).poll_interval,
    );
    Ok((cluster, executor))
}

async fn assessed(
    deployment: &Deployment,
    cluster: &SdkClusterControl,
    executor: &mut LocalExecutor,
    target: &Path,
    modes: &[StepMode],
) -> Result<Assessed, CommandError> {
    let reported = Supervisor::executable_identity(target)?;
    let selected = SelectedExecutable {
        path: reported.path,
        digest: reported.digest,
        identity: reported.release,
    };
    let survey = survey(cluster, executor).await?;
    let exclusive = survey
        .members
        .members
        .iter()
        .filter(|member| member.role != MemberRole::None)
        .all(|member| survey.processes.contains_key(&member.slot));
    let control = ControlProof {
        supervision: if exclusive {
            Supervision::ExclusiveLocal
        } else {
            Supervision::External
        },
        restart_policies_disabled: deployment.restart_policies_disabled,
    };
    let request = AssessmentRequest {
        target: selected.identity.key.clone(),
        profile: deployment.profile(modes),
    };
    let assessment = assess(
        &compiled_matrix()?,
        &request,
        &deployment_observation(&survey),
        &control,
    )?;
    Ok(Assessed {
        survey,
        target: selected,
        assessment,
    })
}

fn coordinated_controller(
    deployment: &Deployment,
) -> Result<CoordinatedRestart<LocalRestartExecutor>, CommandError> {
    let (journal, _) = ControlJournal::<CoordinatedPlan>::open(&coordinated_journal(deployment))?;
    if let Some(open) = journal.state().open_plan()
        && let Some(recovery) = &open.plan.recovery
    {
        check_directories(deployment, &recovery.slots)?;
    }
    let policy = RollingPolicy::from(deployment.policy);
    let executor = LocalRestartExecutor::new(RestartSettings {
        launches: deployment.launches(),
        endpoints: deployment.endpoints(),
        credentials: deployment.credentials()?,
        grace: deployment.stop_grace(),
        poll_interval: policy.poll_interval,
        boot_budget: policy.rejoin_budget.max(Duration::from_secs(1)),
    })?;
    Ok(CoordinatedRestart::new(
        journal,
        executor,
        compiled_matrix()?,
    ))
}

fn coordinated_journal(deployment: &Deployment) -> PathBuf {
    deployment.journal.join(COORDINATED_JOURNAL)
}

/// The one executable every slot runs.
fn source_executable(deployment: &Deployment) -> Result<PathBuf, CommandError> {
    let mut executables = deployment.slots.iter().map(|slot| &slot.executable);
    let first = executables.next().ok_or(CommandError::MixedSource)?;
    if executables.any(|executable| executable != first) {
        return Err(CommandError::MixedSource);
    }
    Ok(first.clone())
}

/// `executable` pinned by its bytes, identified by its own report or, for a
/// build that predates the report, by the catalog line `release` names.
fn pinned(
    executable: &Path,
    release: Option<&str>,
    configuration: Option<PathBuf>,
) -> Result<PinnedBuild, CommandError> {
    let Some(release) = release else {
        let reported = Supervisor::executable_identity(executable)?;
        return Ok(PinnedBuild {
            executable: reported.path,
            digest: reported.digest,
            identity: reported.release,
            proof: IdentityProof::Reported,
            configuration,
        });
    };
    let key = release
        .split_once('/')
        .and_then(|(server, wire)| ReleaseKey::parse(server, wire.parse().ok()?).ok())
        .ok_or_else(|| CommandError::UnknownRelease(release.to_owned()))?;
    let identity = historical_identities()?
        .into_iter()
        .chain([candidate_identity()?])
        .find(|identity| identity.key == key)
        .ok_or_else(|| CommandError::UnknownRelease(release.to_owned()))?;
    Ok(PinnedBuild {
        executable: executable.to_path_buf(),
        digest: digest_file(executable)?,
        identity,
        proof: IdentityProof::Declared,
        configuration,
    })
}

fn newest_recovery_record(backup: &Path) -> Result<PathBuf, CommandError> {
    let newest = fs::read_dir(backup)?
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            name.strip_prefix('g')
                .and_then(|rest| rest.strip_suffix(RECOVERY_SUFFIX))
                .and_then(|generation| generation.parse::<u64>().ok())
        })
        .max()
        .ok_or_else(|| CommandError::NoRecoveryRecord(backup.to_path_buf()))?;
    Ok(recovery_record_path(backup, PlanGeneration(newest)))
}

fn coordinated_report(outcome: RunOutcome) -> Result<ExitCode, CommandError> {
    match outcome {
        RunOutcome::Completed(report) => {
            print(&format!(
                "Coordinated {} {} completed. Every slot runs selection epoch {} at recovery point {}.",
                report.kind, report.generation, report.selection.0, report.recovery_point
            ))?;
            if report.kind == CoordinatedKind::Restore {
                if !report.later_known {
                    print(
                        "No node answered before the restore, so the writes after the cutoff are unknown.",
                    )?;
                }
                print(&format!(
                    "{} acknowledged messages after the cutoff were discarded.",
                    report.discarded.len()
                ))?;
                for discarded in &report.discarded {
                    print(&format!(
                        "Discarded {} offset {}.",
                        discarded.canary, discarded.entry.offset
                    ))?;
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        RunOutcome::Cancelled(generation) => {
            print(&format!(
                "Coordinated plan {generation} was cancelled. Every slot it stopped runs the source build on its own disk."
            ))?;
            Ok(ExitCode::SUCCESS)
        }
        RunOutcome::Halted(recovery) => {
            print(&format!("The plan halted. {recovery}"))?;
            Ok(ExitCode::from(HALTED))
        }
    }
}

fn report(progress: RollProgress) -> Result<ExitCode, CommandError> {
    match progress {
        RollProgress::Completed => {
            print("Every slot runs the target build and every window closed.")?;
            Ok(ExitCode::SUCCESS)
        }
        RollProgress::Cancelled => {
            print("The plan was cancelled after the step in flight was reconciled.")?;
            Ok(ExitCode::SUCCESS)
        }
        RollProgress::Halted(recovery) => {
            print(&format!("The plan halted. {recovery}"))?;
            Ok(ExitCode::from(HALTED))
        }
    }
}

fn describe(plan: &PlanState<RollingPlan>) -> String {
    let order: Vec<String> = plan.plan.order.iter().map(ToString::to_string).collect();
    let mut lines = vec![
        format!("Plan {} is {}.", plan.generation, plan.status()),
        format!(
            "Rolling {} to {} with executable {} in the order {}.",
            plan.plan.source,
            plan.plan.target.identity.key,
            plan.plan.target.path.display(),
            order.join(", ")
        ),
    ];
    for step in &plan.steps {
        let outcome = step
            .outcome
            .as_ref()
            .map_or("outcome unknown", <&'static str>::from);
        lines.push(format!(
            "{} {} on {}: {outcome}.",
            step.intent.step, step.intent.effect, step.intent.target.slot
        ));
    }
    if let Some(recovery) = &plan.recovery {
        lines.push(format!("Halted: {recovery}"));
    }
    lines.join("\n")
}

fn print(text: &str) -> Result<(), CommandError> {
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{text}")?;
    Ok(())
}
