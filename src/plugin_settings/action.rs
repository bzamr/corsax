use corsax_core::InvokeActionResult;

/// Inline feedback produced by one plugin action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ActionFeedback {
    pub(crate) message: Option<String>,
    pub(crate) ok: bool,
}

/// State of the active action, including a multi-step `next_prompt` flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ActionFlow {
    pub(crate) action_id: String,
    pub(crate) busy: bool,
    pub(crate) prompt: Option<String>,
    pub(crate) feedback: Option<ActionFeedback>,
}

impl ActionFlow {
    pub(crate) fn begin(action_id: String) -> Self {
        Self {
            action_id,
            busy: true,
            prompt: None,
            feedback: None,
        }
    }

    pub(crate) fn complete(&mut self, result: &InvokeActionResult) {
        self.busy = false;
        self.prompt = result.next_prompt.clone();
        self.feedback = result.message.as_ref().map(|message| ActionFeedback {
            message: Some(message.clone()),
            ok: result.ok,
        });
        if result.message.is_none() {
            self.feedback = Some(ActionFeedback {
                message: None,
                ok: result.ok,
            });
        }
    }

    pub(crate) fn fail(&mut self, message: String) {
        self.busy = false;
        self.prompt = None;
        self.feedback = Some(ActionFeedback {
            message: Some(message),
            ok: false,
        });
    }

    pub(crate) fn submit_prompt(&mut self) {
        self.prompt = None;
        self.busy = true;
    }

    pub(crate) fn cancel_prompt(&mut self) {
        self.prompt = None;
        self.busy = false;
    }

    pub(crate) fn active(&self) -> bool {
        self.busy || self.prompt.is_some()
    }
}
